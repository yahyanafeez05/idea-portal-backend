"""
Portal API (/api/portal/...): the endpoints used by the IDEA Portal web frontend.

Every endpoint needs a valid `Authorization: Bearer <token>` (issued by
/api/auth/login/ or /api/auth/register/) and checks role and ownership.
Mutations answer {"success": true, "state": {...}} with the caller's refreshed
workspace, so the UI never works from stale data.
"""
import csv
import io
import json
import mimetypes

from django.core.files.base import ContentFile
from django.db import transaction
from django.db.models import Q
from django.http import FileResponse, JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt

from core.models import (
    AccountType, AuthToken, InvitationStatus, Message, NotificationType,
    Project, ProjectFile, ProjectStatus, Query, QueryStatus, Team,
    TeamInvitation, TeamMember, TeamMessage, Topic, TopicStatus, User,
)
from core.views import (
    create_notification, mark_direct_messages_as_read,
    mark_team_messages_as_read, update_direct_message_unread_notifications,
    update_team_unread_notifications,
)

MAX_FILE = 25 * 1024 * 1024
MAX_AVATAR = 1024 * 1024
MAX_PHOTO = 5 * 1024 * 1024
IMAGE_TYPES = {'image/jpeg', 'image/png', 'image/webp', 'image/gif'}
POSTS = ('Administrator', 'Instructor')
DEPARTMENTS = ('CSE', 'AI & DS', 'CYBER SECURITY', 'MECHANICAL', 'ECE', 'EEE',
               'IT', 'EIE', 'MDE', 'AGRICULTURE', 'CIVIL')
SECTIONS = ('1', '2', '3')
PROGRESS = {'not_started': 0, 'in_progress': 50, 'completed': 100}
REVIEW = {
    'Approved': ProjectStatus.APPROVED,
    'In review': ProjectStatus.AWAITING_REVIEW,
    'Needs changes': ProjectStatus.REJECTED,
}


# ---------------------------------------------------------------- plumbing

class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message, self.status = message, status


def _token_user(request):
    # Only a bearer token counts here: never sessions, X-User-Email or ?user_id=.
    parts = request.headers.get('Authorization', '').split()
    if len(parts) != 2 or parts[0].lower() not in ('bearer', 'token'):
        return None
    token = AuthToken.objects.select_related('user').filter(key=parts[1], is_active=True).first()
    return token.user if token and token.user.is_active else None


def _is_teacher(user):
    return user.is_staff or user.account_type in (AccountType.TEACHER, AccountType.FACULTY)


def _role(user):
    return 'teacher' if _is_teacher(user) else 'student'


def api(role=None, **methods):
    """Build a view from {METHOD: handler}; handlers return None (= fresh state), a dict or a response."""
    @csrf_exempt
    def view(request, **kwargs):
        try:
            user = _token_user(request)
            if not user:
                raise ApiError('Please log in to continue.', 401)
            handler = methods.get(request.method)
            if not handler:
                raise ApiError('Method not allowed.', 405)
            if role and _role(user) != role:
                raise ApiError(f'Only {role} accounts can do this.', 403)
            data = request.POST.dict()
            if request.content_type == 'application/json' and request.body:
                try:
                    data = json.loads(request.body)
                except (ValueError, UnicodeDecodeError):
                    raise ApiError('The request body is not valid JSON.')
                if not isinstance(data, dict):
                    raise ApiError('The request body must be an object.')
            if request.method == 'GET':
                result = handler(request, user, data, **kwargs)
            else:
                with transaction.atomic():
                    result = handler(request, user, data, **kwargs)
            if isinstance(result, dict):
                return JsonResponse({'success': True, **result})
            if result is not None:
                return result
            return JsonResponse({'success': True, 'state': build_state(user)})
        except ApiError as error:
            return JsonResponse({'success': False, 'message': error.message}, status=error.status)
    return view


def _text(data, key, limit, required=None):
    value = data.get(key)
    value = value.strip() if isinstance(value, str) else ''
    if required and not value:
        raise ApiError(required)
    if len(value) > limit:
        raise ApiError(f'{key.capitalize()} must be {limit:,} characters or fewer.')
    return value


def _progress(data):
    value = data.get('progress')
    if not isinstance(value, str) or value not in PROGRESS:
        raise ApiError('Choose a valid project progress.')
    return value


def _upload(request, key='file', required=False):
    file = request.FILES.get(key)
    if required and not file:
        raise ApiError('Choose a file to continue.')
    if file and file.size > MAX_FILE:
        raise ApiError('Files must be 25 MB or smaller.')
    return file


def _image(request, key, limit):
    file = request.FILES.get(key)
    if file and (file.content_type not in IMAGE_TYPES or file.size > limit):
        raise ApiError(f'Choose a JPEG, PNG, WebP or GIF image up to {limit // (1024 * 1024)} MB.')
    return file


def _discard(*fields):
    """Delete stored files once the surrounding transaction has committed."""
    for field in fields:
        if field and field.name:
            transaction.on_commit(lambda s=field.storage, n=field.name: s.delete(n))


# ---------------------------------------------------------------- lookups

def _owner(team):
    return team.leader or team.created_by


def _is_member(team, user):
    return _owner(team).id == user.id or team.memberships.filter(user=user).exists()


def _teams_of(user):
    return Team.objects.filter(
        Q(memberships__user=user) | Q(leader=user) | Q(leader__isnull=True, created_by=user)
    ).distinct()


def _team(pk, user, owner=False):
    team = None
    if str(pk).isdigit():
        team = Team.objects.select_related('leader', 'created_by').filter(pk=pk).first()
    if not team or not _is_member(team, user):
        raise ApiError('This team is no longer available.', 404)
    if owner and _owner(team).id != user.id:
        raise ApiError('Only the team leader can do this.', 403)
    return team


def _personal(pk, user):
    project = Project.objects.filter(pk=pk, owner=user, team__isnull=True).first()
    if not project:
        raise ApiError('This project could not be found.', 404)
    return project


def _latest_file(project):
    files = list(project.files.all())
    return files[0] if files else None


def _students():
    return User.objects.filter(is_active=True, is_staff=False).exclude(
        account_type__in=(AccountType.TEACHER, AccountType.FACULTY))


def _notify_teachers(title, message, kind):
    teachers = User.objects.filter(is_active=True).filter(
        Q(is_staff=True) | Q(account_type__in=(AccountType.TEACHER, AccountType.FACULTY)))
    for teacher in teachers:
        create_notification(teacher, title, message, kind)


# ---------------------------------------------------------------- serializers

def _iso(value):
    return value.isoformat() if value else None


def _account(user):
    data = {'id': user.id, 'name': user.full_name, 'email': user.email, 'role': _role(user),
            'department': user.department, 'section': user.section}
    if _is_teacher(user):
        data['post'] = user.post or POSTS[0]
    return data


def _project_status(project):
    if project.status == ProjectStatus.APPROVED:
        return 'Approved'
    if project.status == ProjectStatus.REJECTED:
        return 'Needs changes'
    if project.status in (ProjectStatus.AWAITING_REVIEW, ProjectStatus.SUBMITTED, ProjectStatus.COMPLETED):
        return 'In review'
    return 'Selected'


def _project_progress(project):
    if project.progress >= 100:
        return 'completed'
    return 'in_progress' if project.progress > 0 else 'not_started'


def _snapshot(project):
    return json.dumps([project.title, project.description,
                       project.attachment_version, _project_progress(project)])


def _project(project):
    file = _latest_file(project)
    selected = project.topic_id and not project.submitted_at
    when = (project.selected_at if selected else project.submitted_at) or project.created_at
    snapshot = _snapshot(project)
    return {
        'id': str(project.id),
        'name': project.title,
        'description': project.description,
        'type': f'Topic {project.topic.case_code}' if project.topic else 'Project submission',
        'topicCase': project.topic.case_code if project.topic else '',
        'dateLabel': 'Selected' if selected else 'Submitted',
        'submittedAt': _iso(when),
        'status': _project_status(project),
        'progress': _project_progress(project),
        'color': 'blue' if project.topic_id else 'orange',
        'fileName': file.filename if file else '',
        'remark': project.feedback,
        'submittedBy': project.owner.email,
        'sharedTeamIds': [str(copy.team_id) for copy in project.shared_copies.all()
                          if copy.team_id and copy.share_snapshot == snapshot],
    }


def _submission(project):
    owner = project.owner
    return {**_project(project), 'studentName': owner.full_name, 'studentEmail': owner.email,
            'department': owner.department, 'section': owner.section}


def _team_dict(team, user):
    owner = _owner(team)
    members = {owner.id: {'email': owner.email, 'status': 'accepted'}}
    for membership in team.memberships.all():
        members[membership.user_id] = {'email': membership.user.email, 'status': 'accepted'}
    insider = user.id in members or _is_teacher(user)
    for item in team.invitations.all():
        if item.status == InvitationStatus.PENDING and item.invited_user_id not in members:
            if insider or item.invited_user_id == user.id:
                members[item.invited_user_id] = {'email': item.invited_user.email, 'status': 'pending'}
    return {
        'id': str(team.id), 'name': team.name, 'description': team.description,
        'photo': f'/portal/media/team-photo/{team.id}/?v={team.photo.name}' if team.photo else '',
        'ownerEmail': owner.email, 'createdAt': _iso(team.created_at),
        'members': list(members.values()),
        'projects': [_project(p) for p in team.projects.all()] if insider else [],
    }


def _query(query):
    return {
        'id': query.id, 'title': query.title, 'details': query.description,
        'submittedAt': _iso(query.created_at), 'answered': bool(query.response),
        'response': query.response, 'answeredAt': _iso(query.responded_at),
        'answeredBy': query.responded_by.full_name if query.responded_by else '',
        'meta': 'Answered' if query.response else 'Awaiting teacher reply',
        'ownerEmail': query.asked_by.email, 'studentName': query.asked_by.full_name,
    }


def _message(message, kind):
    return {
        'id': message.id, 'fromEmail': message.sender.email, 'fromName': message.sender.full_name,
        'text': message.content, 'sentAt': _iso(message.created_at),
        'attachment': {
            'path': f'/portal/media/{kind}/{message.id}/',
            'fileName': message.attachment_name or 'attachment',
            'mimeType': message.attachment_type,
        } if message.attachment else None,
    }


def _topics():
    owned = {}
    for team in Team.objects.select_related('leader', 'created_by'):
        owned.setdefault(_owner(team).id, team.name)
    return [{
        'Case': t.case_code, 'Title': t.title, 'Domain': t.domain, 'Level': t.level,
        'Team ID': (t.team.name if t.team else owned.get(t.selected_by_id)
                    or (t.selected_by.full_name if t.selected_by else '')),
        'Guide': t.guide, 'Status': str(t.get_status_display()),
    } for t in Topic.objects.select_related('team', 'selected_by')]


def build_state(user):
    user = User.objects.get(pk=user.pk)
    projects = Project.objects.select_related('owner', 'topic').prefetch_related('files', 'shared_copies')
    teams = Team.objects.select_related('leader', 'created_by').prefetch_related(
        'memberships__user', 'invitations__invited_user',
        'projects__owner', 'projects__topic', 'projects__files', 'projects__shared_copies')
    queries = Query.objects.select_related('asked_by', 'responded_by')
    submissions, own = [], []
    if _is_teacher(user):
        submissions = [_submission(p) for p in projects.filter(team__isnull=True) if not _is_teacher(p.owner)]
    else:
        own = [_project(p) for p in projects.filter(owner=user, team__isnull=True)]
        queries = queries.filter(asked_by=user)
        teams = teams.filter(
            Q(memberships__user=user) | Q(leader=user) | Q(leader__isnull=True, created_by=user)
            | Q(invitations__invited_user=user, invitations__status=InvitationStatus.PENDING)).distinct()
    teams = list(teams)
    accounts = {u.email: _account(u) for u in _students()}
    for team in teams:
        for person in [_owner(team), *(m.user for m in team.memberships.all())]:
            accounts.setdefault(person.email, _account(person))
    notes = [n.to_dict() for n in user.notifications.all()[:30]]
    return {
        'account': {**_account(user),
                    'avatar': f'/portal/media/avatar/{user.id}/?v={user.avatar.name}' if user.avatar else ''},
        'accounts': accounts,
        'projects': own,
        'submissions': submissions,
        'queries': [_query(q) for q in queries],
        'teams': [_team_dict(t, user) for t in teams],
        'topics': _topics(),
        'notifications': [{'id': n['id'], 'title': n['title'], 'text': n['message'],
                           'time': n['time_ago']} for n in notes],
        'unread': user.notifications.filter(is_read=False).count(),
    }


# ---------------------------------------------------------------- account

def get_state(request, user, data):
    return None


def update_profile(request, user, data):
    user.full_name = _text(data, 'name', 150, 'Enter your name.')
    if _is_teacher(user):
        if data.get('post') not in POSTS:
            raise ApiError('Choose a valid position.')
        user.post = data['post']
    else:
        if data.get('department') not in DEPARTMENTS or data.get('section') not in SECTIONS:
            raise ApiError('Choose a valid department and section.')
        user.department, user.section = data['department'], data['section']
    avatar = _image(request, 'avatar', MAX_AVATAR)
    if avatar:
        _discard(user.avatar)
        user.avatar = avatar
    user.save()


def _heir(team, leaving):
    owner = _owner(team)
    if owner.id != leaving.id:
        return owner
    membership = team.memberships.select_related('user').exclude(user=leaving).order_by('joined_at').first()
    return membership.user if membership else None


def delete_profile(request, user, data):
    for team in Team.objects.filter(Q(leader=user) | Q(created_by=user)):
        heir = _heir(team, user)
        if not heir:
            _delete_team(team)
            continue
        if _owner(team).id == user.id:
            team.leader = heir
        if team.created_by_id == user.id:
            team.created_by = heir
        team.save()
    for project in Project.objects.select_related('team__leader', 'team__created_by').filter(owner=user):
        if project.team:  # work shared with a team outlives its submitter
            project.owner = _owner(project.team)
            project.save()
        else:
            _delete_project(project)
    Topic.objects.filter(selected_by=user, team__isnull=True).update(
        selected_by=None, selected_at=None, status=TopicStatus.AVAILABLE)
    for messages in (user.sent_messages, user.received_messages, user.team_messages_sent):
        _discard(*(m.attachment for m in messages.all()))
    _discard(user.avatar)
    user.delete()
    return {'message': 'Profile and workspace deleted.'}


def read_notifications(request, user, data):
    user.notifications.filter(is_read=False).update(is_read=True, read_at=timezone.now())


# ---------------------------------------------------------------- projects

def _delete_project(project):
    _discard(*(f.file for f in project.files.all()))
    project.delete()  # also frees the topic, see Project.delete


def _set_file(project, file, user, content_type=''):
    old = _latest_file(project)
    ProjectFile.objects.create(
        project=project, file=file, filename=file.name[:255], file_size=file.size,
        file_type=(content_type or getattr(file, 'content_type', '') or '')[:100], uploaded_by=user)
    if old:
        _discard(old.file)
        old.delete()
    project.refresh_from_db()  # saving a ProjectFile can move status and progress


def create_project(request, user, data):
    """A direct submission for review, personal or on behalf of a team."""
    title = _text(data, 'title', 120, 'Enter a project name.')
    note = _text(data, 'note', 2000)
    progress, file = _progress(data), _upload(request)
    if progress == 'completed' and not file:
        raise ApiError('Attach a project file to submit a completed project.')
    team = _team(data['team_id'], user) if data.get('team_id') else None
    project = Project.objects.create(
        title=title, description=note, owner=user, team=team, progress=PROGRESS[progress],
        status=ProjectStatus.AWAITING_REVIEW, attachment_version=1 if file else 0)
    if file:
        _set_file(project, file, user)
    _notify_teachers('New submission', f"{user.full_name} submitted '{title}' for review.",
                     NotificationType.REVIEW_QUEUE)


def select_topic(request, user, data):
    case = _text(data, 'case', 50, 'Choose a topic.')
    topic = Topic.objects.filter(case_code__iexact=case).first()
    if not topic:
        raise ApiError('This topic could not be found.', 404)
    teams = list(_teams_of(user).select_related('leader', 'created_by').prefetch_related('memberships'))
    if any(_owner(t).id != user.id for t in teams):
        raise ApiError('Your team leader chooses the topic for your team.', 403)
    # One active topic per student or team, and one student or team per topic.
    people = {user.id} | {m.user_id for t in teams for m in t.memberships.all()}
    held = Topic.objects.filter(Q(selected_by__in=people) | Q(team__in=teams)).exclude(
        status__in=(TopicStatus.AVAILABLE, TopicStatus.COMPLETED)).first()
    if held and held.id == topic.id:
        raise ApiError('That project has already been chosen.', 409)
    if held:
        raise ApiError(f'You already chose “{held.title}”. Delete that project to pick another topic.', 409)
    now = timezone.now()
    claimed = Topic.objects.filter(
        pk=topic.pk, status=TopicStatus.AVAILABLE, team__isnull=True, selected_by__isnull=True,
    ).update(selected_by=user, selected_at=now, status=TopicStatus.SELECTED)
    if not claimed:
        raise ApiError('This topic has already been selected by another team.', 409)
    Project.objects.create(title=topic.title[:200], topic=topic, owner=user, is_selected=True,
                           selected_at=now, status=ProjectStatus.NOT_STARTED)


def edit_project(request, user, data, pk):
    project = _personal(pk, user)
    project.title = _text(data, 'name', 120, 'Enter a project name.')
    project.description = _text(data, 'description', 2000)
    project.save()


def delete_project(request, user, data, pk):
    project = Project.objects.filter(pk=pk).first()
    if project and project.team_id:
        _team(project.team_id, user, owner=True)
    else:
        project = _personal(pk, user)
    _delete_project(project)


def set_progress(request, user, data, pk):
    project, progress = _personal(pk, user), _progress(data)
    if progress == 'completed' and not _latest_file(project):
        raise ApiError('Attach a project file before marking it completed.')
    project.progress = PROGRESS[progress]
    if project.status in (ProjectStatus.NOT_STARTED, ProjectStatus.IN_PROGRESS, ProjectStatus.DRAFT):
        project.status = ProjectStatus.IN_PROGRESS if project.progress else ProjectStatus.NOT_STARTED
    project.save()


def attach_file(request, user, data, pk):
    project = _personal(pk, user)
    _set_file(project, _upload(request, required=True), user)
    project.attachment_version += 1
    project.save()


def remove_file(request, user, data, pk):
    project = _personal(pk, user)
    file = _latest_file(project)
    if not file:
        raise ApiError('This project has no attached file.', 404)
    _discard(file.file)
    file.delete()
    project.refresh_from_db()
    if project.progress >= 100:  # "completed" needs a file
        project.progress = PROGRESS['in_progress']
    project.attachment_version += 1
    project.save()


def share_project(request, user, data, pk):
    project = _personal(pk, user)
    team = _team(data.get('team_id'), user, owner=True)
    snapshot = _snapshot(project)
    old = Project.objects.filter(team=team, shared_from=project).first()
    if old and old.share_snapshot == snapshot:
        raise ApiError(f'This project is already shared with {team.name}.', 409)
    copy = Project.objects.create(
        title=project.title, description=project.description, owner=user, team=team,
        progress=project.progress, status=ProjectStatus.AWAITING_REVIEW, feedback=project.feedback,
        attachment_version=project.attachment_version, shared_from=project, share_snapshot=snapshot)
    source = _latest_file(project)
    if source:
        try:
            with source.file.open('rb') as handle:
                content = ContentFile(handle.read(), name=source.filename)
        except OSError:
            raise ApiError('The project file is unavailable. Attach it again before sharing.')
        _set_file(copy, content, user, source.file_type)
    if old:
        _delete_project(old)
    for membership in team.memberships.select_related('user').exclude(user=user):
        create_notification(membership.user, 'Project shared',
                            f"{user.full_name} shared '{copy.title}' with {team.name}.",
                            NotificationType.PROJECT_UPDATE)
    if not old:
        _notify_teachers('Team submission', f"{team.name} submitted '{copy.title}'.",
                         NotificationType.REVIEW_QUEUE)


def review_project(request, user, data, pk):
    project = Project.objects.select_related('owner').filter(pk=pk).first()
    if not project:
        raise ApiError('This project could not be found.', 404)
    status = data.get('status')
    if not isinstance(status, str) or status not in REVIEW:
        raise ApiError('Choose a valid review status.')
    project.status, project.feedback = REVIEW[status], _text(data, 'remark', 5000)
    project.reviewed_by, project.reviewed_at = user, timezone.now()
    project.save()
    create_notification(
        project.owner, f'Project review: {status}',
        f"{user.full_name} reviewed '{project.title}'. {project.feedback}".strip(),
        NotificationType.PROJECT_FEEDBACK)


# ---------------------------------------------------------------- topics

TOPIC_COLUMNS = {
    'case': 'case_code', 'case id': 'case_code', 'case_code': 'case_code',
    'title': 'title', 'topic': 'title', 'project title': 'title', 'case title': 'title',
    'domain': 'domain', 'level': 'level', 'guide': 'guide',
}


def upload_topics(request, user, data):
    """Add topics, or update their details by case code. Selections are never touched."""
    file = _upload(request, required=True)
    try:
        text = file.read().decode('utf-8-sig').strip()
    except UnicodeDecodeError:
        raise ApiError('Upload a UTF-8 CSV, TSV, TXT or JSON file.')
    try:
        rows = json.loads(text)
    except ValueError:
        header = text.split('\n', 1)[0]
        delimiter = max(',;\t|', key=header.count)
        try:
            rows = list(csv.DictReader(io.StringIO(text), delimiter=delimiter))
        except csv.Error:
            raise ApiError('The file could not be read as a table.')
    parsed = []
    for row in rows if isinstance(rows, list) else [rows]:
        if not isinstance(row, dict):
            continue
        item = {}
        for key, value in row.items():
            field = TOPIC_COLUMNS.get(str(key or '').strip().lower())
            if field and value not in (None, ''):
                item[field] = str(value).strip()[:Topic._meta.get_field(field).max_length]
        if item.get('case_code') and item.get('title'):
            parsed.append(item)
    if not parsed:
        raise ApiError('The file needs a header row with Case and Title columns.')
    for item in parsed:
        Topic.objects.update_or_create(case_code=item.pop('case_code'), defaults=item)


# ---------------------------------------------------------------- teams

def create_team(request, user, data):
    team = Team.objects.create(
        name=_text(data, 'name', 80, 'Enter a team name to continue.'),
        description=_text(data, 'description', 220),
        photo=_image(request, 'photo', MAX_PHOTO), created_by=user, leader=user)
    TeamMember.objects.create(team=team, user=user, role='Leader')


def edit_team(request, user, data, pk):
    team = _team(pk, user, owner=True)
    team.name = _text(data, 'name', 80, 'Enter a team name to continue.')
    team.description = _text(data, 'description', 220)
    photo = _image(request, 'photo', MAX_PHOTO)
    if photo:
        _discard(team.photo)
        team.photo = photo
    team.save()


def _delete_team(team):
    for project in team.projects.all():
        _delete_project(project)
    _discard(team.photo, *(m.attachment for m in team.messages.all()))
    team.delete()


def delete_team(request, user, data, pk):
    _delete_team(_team(pk, user, owner=True))


def invite(request, user, data, pk):
    team = _team(pk, user, owner=True)
    student = _students().filter(email__iexact=_text(data, 'email', 254, 'Enter an email address.')).first()
    if not student:
        raise ApiError('No student account was found with that email.', 404)
    if _is_member(team, student) or team.invitations.filter(
            invited_user=student, status=InvitationStatus.PENDING).exists():
        raise ApiError('This student is already a member or has a pending invitation.', 409)
    TeamInvitation.objects.create(team=team, invited_by=user, invited_user=student)
    create_notification(student, 'Team invitation', f'{user.full_name} invited you to join {team.name}.',
                        NotificationType.TEAM_INVITE)


def respond_invite(request, user, data, pk):
    accept = data.get('accept')
    if not isinstance(accept, bool):
        raise ApiError('Accept or decline the invitation.')
    pending = list(TeamInvitation.objects.select_related('team').filter(
        team_id=pk, invited_user=user, status=InvitationStatus.PENDING))
    if not pending:
        raise ApiError('This team invitation is no longer available.', 404)
    team = pending[0].team
    for item in pending:
        item.status = InvitationStatus.ACCEPTED if accept else InvitationStatus.REJECTED
        item.responded_at = timezone.now()
        item.save()
    if accept:
        TeamMember.objects.get_or_create(team=team, user=user, defaults={'role': 'Member'})
    create_notification(
        _owner(team), f"Invitation {'accepted' if accept else 'declined'}",
        f"{user.full_name} {'joined' if accept else 'declined to join'} {team.name}.",
        NotificationType.TEAM_INVITE_ACCEPTED if accept else NotificationType.TEAM_INVITE_REJECTED)


# ---------------------------------------------------------------- queries

def ask(request, user, data):
    title = _text(data, 'title', 200, 'Enter a question subject.')
    Query.objects.create(title=title, description=_text(data, 'details', 5000, 'Enter the question details.'),
                         asked_by=user)
    _notify_teachers('Question received', f'{user.full_name} asked: {title}', NotificationType.QUESTION_RECEIVED)


def _own_query(pk, user):
    query = Query.objects.filter(pk=pk, asked_by=user).first()
    if not query:
        raise ApiError('This question is no longer available.', 404)
    return query


def edit_query(request, user, data, pk):
    query = _own_query(pk, user)
    query.title = _text(data, 'title', 200, 'Enter a question subject.')
    query.description = _text(data, 'details', 5000, 'Enter the question details.')
    query.response, query.responded_by, query.responded_at = '', None, None
    query.status = QueryStatus.OPEN
    query.save()


def delete_query(request, user, data, pk):
    _own_query(pk, user).delete()


def answer(request, user, data, pk):
    query = Query.objects.select_related('asked_by').filter(pk=pk).first()
    if not query:
        raise ApiError('This student question is no longer available.', 404)
    query.response = _text(data, 'response', 5000, 'Write an answer to continue.')
    query.responded_by, query.responded_at, query.status = user, timezone.now(), QueryStatus.ANSWERED
    query.save()
    create_notification(query.asked_by, 'Teacher reply', f"{user.full_name} answered '{query.title}'.",
                        NotificationType.TEACHER_REPLY)


# ---------------------------------------------------------------- chat

def _peer(pk, user):
    peer = _students().filter(pk=pk).exclude(pk=user.pk).first()
    if not peer:
        raise ApiError('This student account is not available for chat.', 404)
    return peer


def _chat_payload(request, data):
    text, file = _text(data, 'message', 2000), _upload(request, 'attachment')
    if not text and not file:
        raise ApiError('Write a message or attach a file before sending.')
    payload = {'content': text}
    if file:
        payload.update(attachment=file, attachment_name=file.name[:255], attachment_size=file.size,
                       attachment_type=(file.content_type or 'application/octet-stream')[:100])
    return payload


def _latest(queryset):
    return list(queryset.select_related('sender').order_by('-created_at', '-id')[:200])[::-1]


def team_chat(request, user, data, pk):
    team = _team(pk, user)
    mark_team_messages_as_read(team, user)
    return {'messages': [_message(m, 'team-message') for m in _latest(team.messages.all())]}


def send_team_chat(request, user, data, pk):
    team = _team(pk, user)
    TeamMessage.objects.create(team=team, sender=user, **_chat_payload(request, data)).read_by.add(user)
    update_team_unread_notifications(team, user)
    return team_chat(request, user, data, pk)


def direct_chat(request, user, data, pk):
    peer = _peer(pk, user)
    mark_direct_messages_as_read(peer, user)
    return {'messages': [_message(m, 'message') for m in _latest(Message.objects.filter(
        Q(sender=user, recipient=peer) | Q(sender=peer, recipient=user)))]}


def send_direct_chat(request, user, data, pk):
    peer = _peer(pk, user)
    Message.objects.create(sender=user, recipient=peer, **_chat_payload(request, data))
    update_direct_message_unread_notifications(user, peer)
    return direct_chat(request, user, data, pk)


# ---------------------------------------------------------------- files

def media(request, user, data, kind, pk):
    """Serve a stored file to the people allowed to see its parent record."""
    field, name = None, ''
    if kind == 'project':
        project = Project.objects.select_related('team').filter(pk=pk).first()
        if project and (_is_teacher(user) or (
                _is_member(project.team, user) if project.team else project.owner_id == user.id)):
            file = _latest_file(project)
            if file:
                field, name = file.file, file.filename
    elif kind == 'team-message':
        message = TeamMessage.objects.select_related('team').filter(pk=pk).first()
        if message and _is_member(message.team, user):
            field, name = message.attachment, message.attachment_name
    elif kind == 'message':
        message = Message.objects.filter(Q(sender=user) | Q(recipient=user), pk=pk).first()
        if message:
            field, name = message.attachment, message.attachment_name
    elif kind == 'team-photo':
        team = Team.objects.filter(pk=pk).first()
        if team and (_is_teacher(user) or _is_member(team, user) or team.invitations.filter(
                invited_user=user, status=InvitationStatus.PENDING).exists()):
            field = team.photo
    elif kind == 'avatar' and pk == user.id:
        field = user.avatar
    if not field:
        raise ApiError('The attached file is not available.', 404)
    try:
        handle = field.open('rb')
    except OSError:
        raise ApiError('The attached file is not available.', 404)
    name = name or field.name.rsplit('/', 1)[-1]
    response = FileResponse(handle, as_attachment=True, filename=name,
                            content_type=mimetypes.guess_type(name)[0] or 'application/octet-stream')
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'private, no-store'
    return response

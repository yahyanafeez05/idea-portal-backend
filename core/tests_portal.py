import re
import shutil
import tempfile

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import TestCase, override_settings

from core.models import AuthToken, Project, Team, Topic, User

MEDIA = tempfile.mkdtemp()


@override_settings(MEDIA_ROOT=MEDIA)
class PortalApiTests(TestCase):
    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        shutil.rmtree(MEDIA, ignore_errors=True)

    def setUp(self):
        call_command('seed_topics', stdout=_Quiet())
        self.users = {}
        for name, kind in (('ann', 'student'), ('bob', 'student'), ('cat', 'student'), ('prof', 'teacher')):
            user = User.objects.create_user(f'{name}@example.com', 'Xk29!pass', full_name=name.title(),
                                            department='CSE', account_type=kind, section='1')
            self.users[name] = (user, AuthToken.create_for_user(user).key)

    def call(self, who, method, path, data=None, status=200, form=False):
        headers = {'Authorization': f'Bearer {self.users[who][1]}'} if who else {}
        kwargs = {'data': data or {}} if form else {'data': data or {}, 'content_type': 'application/json'}
        if method == 'get':
            kwargs = {}
        response = getattr(self.client, method)(f'/api/portal/{path}', headers=headers, **kwargs)
        if status:
            self.assertEqual(response.status_code, status, response.content if not response.streaming else path)
        return response

    def state(self, who):
        return self.call(who, 'get', 'state/').json()['state']

    def file(self, name='a.txt', body=b'hello'):
        return SimpleUploadedFile(name, body, content_type='text/plain')

    def team(self):
        self.call('ann', 'post', 'teams/', {'name': 'Alpha'}, form=True)
        team = Team.objects.get()
        self.call('ann', 'post', f'teams/{team.id}/invite/', {'email': 'bob@example.com'})
        self.call('bob', 'post', f'teams/{team.id}/respond/', {'accept': True})
        return team

    def test_only_bearer_tokens_authenticate(self):
        self.call(None, 'get', 'state/', status=401)
        self.assertEqual(self.client.get('/api/portal/state/?user_id=1').status_code, 401)
        self.assertEqual(self.client.get('/api/portal/state/', headers={'X-User-Email': 'ann@example.com'}).status_code, 401)

    def test_legacy_endpoints_are_closed(self):
        from core.urls import urlpatterns
        headers = {'Authorization': f"Bearer {self.users['ann'][1]}"}
        for pattern in urlpatterns:
            path = re.sub(r'<[^>]+>', '1', str(pattern.pattern))
            for prefix in ('', 'api/', 'auth/', 'api/auth/'):
                if pattern.name in ('auth-register', 'auth-login', 'auth-logout', 'register', 'login', 'logout'):
                    continue
                with self.subTest(prefix + path):
                    self.assertEqual(self.client.get(f'/{prefix}{path}', headers=headers).status_code, 404)
        for name in ('login', 'register'):
            self.assertEqual(self.client.get(f'/api/auth/{name}/').status_code, 200)
        login = self.client.post('/api/auth/login/', {'email': 'ann@example.com', 'password': 'Xk29!pass'}, content_type='application/json')
        token = {'Authorization': 'Bearer ' + login.json()['token']}
        self.assertEqual(self.client.post('/api/auth/logout/', headers=token).status_code, 200)
        self.call('ann', 'get', 'state/', status=401)

    def test_topic_is_exclusive_and_one_per_student(self):
        self.call('ann', 'post', 'topics/select/', {'case': 'H1'})
        self.call('bob', 'post', 'topics/select/', {'case': 'H1'}, 409)
        self.call('ann', 'post', 'topics/select/', {'case': 'H2'}, 409)
        self.call('prof', 'post', 'topics/select/', {'case': 'H3'}, 403)
        pk = self.state('ann')['projects'][0]['id']
        self.call('bob', 'delete', f'projects/{pk}/', status=404)
        self.call('ann', 'delete', f'projects/{pk}/')
        self.call('bob', 'post', 'topics/select/', {'case': 'H1'})

    def test_project_review_flow_and_file_privacy(self):
        self.call('ann', 'post', 'topics/select/', {'case': 'H1'})
        pk = self.state('ann')['projects'][0]['id']
        self.call('ann', 'post', f'projects/{pk}/progress/', {'progress': 'completed'}, 400)
        self.call('bob', 'post', f'projects/{pk}/file/', {'file': self.file()}, 404, form=True)
        self.call('ann', 'post', f'projects/{pk}/file/', {'file': self.file()}, form=True)
        self.call('ann', 'post', f'projects/{pk}/progress/', {'progress': 'completed'})
        path = f'media/project/{pk}/'
        self.assertEqual(b''.join(self.call('ann', 'get', path).streaming_content), b'hello')
        self.assertEqual(b''.join(self.call('prof', 'get', path).streaming_content), b'hello')
        self.call('bob', 'get', path, status=404)
        self.call('ann', 'post', f'projects/{pk}/review/', {'status': 'Approved'}, 403)
        self.call('prof', 'post', f'projects/{pk}/review/', {'status': 'Needs changes', 'remark': 'More tests'})
        project = self.state('ann')['projects'][0]
        self.assertEqual((project['status'], project['remark'], project['progress']),
                         ('Needs changes', 'More tests', 'completed'))
        self.call('ann', 'delete', f'projects/{pk}/file/')
        self.assertEqual(self.state('ann')['projects'][0]['progress'], 'in_progress')

    def test_share_to_team(self):
        team = self.team()
        self.call('ann', 'post', 'topics/select/', {'case': 'H1'})
        self.call('bob', 'post', 'topics/select/', {'case': 'H2'}, 403)
        pk = self.state('ann')['projects'][0]['id']
        self.call('ann', 'post', f'projects/{pk}/file/', {'file': self.file()}, form=True)
        self.call('ann', 'post', f'projects/{pk}/share/', {'team_id': str(team.id)})
        self.call('ann', 'post', f'projects/{pk}/share/', {'team_id': str(team.id)}, 409)
        self.assertEqual(self.state('ann')['projects'][0]['sharedTeamIds'], [str(team.id)])
        self.call('ann', 'patch', f'projects/{pk}/', {'name': 'New name', 'description': ''})
        self.assertEqual(self.state('ann')['projects'][0]['sharedTeamIds'], [])
        self.call('ann', 'post', f'projects/{pk}/share/', {'team_id': str(team.id)})
        shared = self.state('bob')['teams'][0]['projects']
        self.assertEqual([(p['name'], p['fileName']) for p in shared], [('New name', 'a.txt')])
        self.call('bob', 'get', f"media/project/{shared[0]['id']}/")
        self.call('cat', 'get', f"media/project/{shared[0]['id']}/", status=404)
        self.call('bob', 'delete', f"projects/{shared[0]['id']}/", status=403)
        self.call('ann', 'delete', f"projects/{shared[0]['id']}/")
        self.assertEqual(Topic.objects.get(case_code='H1').status, 'selected')

    def test_team_permissions(self):
        team = self.team()
        self.call('bob', 'post', f'teams/{team.id}/', {'name': 'X'}, 403, form=True)
        self.call('cat', 'delete', f'teams/{team.id}/', status=404)
        self.call('cat', 'post', f'teams/{team.id}/respond/', {'accept': True}, 404)
        self.call('ann', 'post', f'teams/{team.id}/invite/', {'email': 'bob@example.com'}, 409)
        self.call('ann', 'post', f'teams/{team.id}/invite/', {'email': 'prof@example.com'}, 404)
        self.assertEqual(self.state('cat')['teams'], [])

    def test_chat_privacy(self):
        team = self.team()
        self.call('bob', 'post', f'chat/team/{team.id}/', {'message': 'hi', 'attachment': self.file()}, form=True)
        message = self.call('ann', 'get', f'chat/team/{team.id}/').json()['messages'][0]
        self.call('ann', 'get', message['attachment']['path'].replace('/portal/', ''))
        self.call('cat', 'get', message['attachment']['path'].replace('/portal/', ''), status=404)
        self.call('cat', 'get', f'chat/team/{team.id}/', status=404)
        bob = self.users['bob'][0].id
        self.call('ann', 'post', f'chat/direct/{bob}/', {'message': 'secret'}, form=True)
        self.assertEqual(self.call('cat', 'get', f'chat/direct/{bob}/').json()['messages'], [])
        self.call('ann', 'post', f'chat/direct/{bob}/', {'message': ' '}, 400, form=True)

    def test_queries(self):
        self.call('ann', 'post', 'queries/', {'title': 'Q', 'details': 'D'})
        pk = self.state('prof')['queries'][0]['id']
        self.call('bob', 'delete', f'queries/{pk}/', status=404)
        self.call('ann', 'post', f'queries/{pk}/answer/', {'response': 'x'}, 403)
        self.call('prof', 'post', f'queries/{pk}/answer/', {'response': 'A'})
        self.assertEqual(self.state('ann')['queries'][0]['answeredBy'], 'Prof')
        self.call('ann', 'patch', f'queries/{pk}/', {'title': 'Q2', 'details': 'D'})
        self.assertFalse(self.state('ann')['queries'][0]['answered'])

    def test_topic_upload_keeps_selections(self):
        self.call('ann', 'post', 'topics/select/', {'case': 'H1'})
        upload = self.file('t.csv', b'Case,Title,Status\nH1,"Renamed, topic",Available\nZ1,New,\n')
        self.call('ann', 'post', 'topics/upload/', {'file': self.file()}, 403, form=True)
        self.call('prof', 'post', 'topics/upload/', {'file': upload}, form=True)
        topic = Topic.objects.get(case_code='H1')
        self.assertEqual((topic.title, topic.status), ('Renamed, topic', 'selected'))
        self.assertTrue(Topic.objects.filter(case_code='Z1').exists())

    def test_profile_update_and_delete_hands_over_team(self):
        team = self.team()
        self.call('ann', 'post', 'topics/select/', {'case': 'H1'})
        self.call('ann', 'post', 'projects/', {'title': 'T', 'progress': 'not_started', 'team_id': team.id}, form=True)
        self.call('ann', 'post', 'profile/', {'name': 'Anna', 'department': 'IT', 'section': '2'}, form=True)
        self.assertEqual(self.state('ann')['account']['department'], 'IT')
        self.call('ann', 'delete', 'profile/')
        self.call('ann', 'get', 'state/', status=401)
        team.refresh_from_db()
        self.assertEqual(team.leader.email, 'bob@example.com')
        self.assertEqual(Project.objects.get().owner.email, 'bob@example.com')
        self.assertEqual(Topic.objects.get(case_code='H1').status, 'available')

    def test_bad_input_is_rejected_not_crashed(self):
        self.call('ann', 'post', 'topics/select/', {'case': 5}, 400)
        self.call('ann', 'post', 'queries/', {'title': ['x']}, 400)
        self.call('ann', 'post', 'projects/', {'title': 'T', 'progress': 'x'}, 400, form=True)
        self.call('ann', 'post', 'projects/', {'title': 'T', 'progress': 'completed'}, 400, form=True)
        self.call('prof', 'post', 'topics/upload/', {'file': self.file('x.csv', b'\xff\xfe\x00')}, 400, form=True)


class _Quiet:
    def write(self, *args):
        pass

from django.urls import path

from core import portal_api as p

urlpatterns = [
    path('state/', p.api(GET=p.get_state)),
    path('profile/', p.api(POST=p.update_profile, DELETE=p.delete_profile)),
    path('notifications/read/', p.api(POST=p.read_notifications)),

    path('projects/', p.api('student', POST=p.create_project)),
    path('projects/<int:pk>/', p.api('student', PATCH=p.edit_project, DELETE=p.delete_project)),
    path('projects/<int:pk>/progress/', p.api('student', POST=p.set_progress)),
    path('projects/<int:pk>/file/', p.api('student', POST=p.attach_file, DELETE=p.remove_file)),
    path('projects/<int:pk>/share/', p.api('student', POST=p.share_project)),
    path('projects/<int:pk>/review/', p.api('teacher', POST=p.review_project)),

    path('topics/select/', p.api('student', POST=p.select_topic)),
    path('topics/upload/', p.api('teacher', POST=p.upload_topics)),

    path('teams/', p.api('student', POST=p.create_team)),
    path('teams/<int:pk>/', p.api('student', POST=p.edit_team, DELETE=p.delete_team)),
    path('teams/<int:pk>/invite/', p.api('student', POST=p.invite)),
    path('teams/<int:pk>/respond/', p.api('student', POST=p.respond_invite)),

    path('queries/', p.api('student', POST=p.ask)),
    path('queries/<int:pk>/', p.api('student', PATCH=p.edit_query, DELETE=p.delete_query)),
    path('queries/<int:pk>/answer/', p.api('teacher', POST=p.answer)),

    path('chat/team/<int:pk>/', p.api('student', GET=p.team_chat, POST=p.send_team_chat)),
    path('chat/direct/<int:pk>/', p.api('student', GET=p.direct_chat, POST=p.send_direct_chat)),

    path('media/<slug:kind>/<int:pk>/', p.api(GET=p.media)),
]

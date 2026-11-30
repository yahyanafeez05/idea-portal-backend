from django.db import migrations


def seed_teacher_codes(apps, schema_editor):
    TeacherAccessCode = apps.get_model('core', 'TeacherAccessCode')
    TeacherAccessCode.objects.get_or_create(
        code='Mentor-VEC',
        defaults={
            'description': 'Official Teacher Sign-In Code for VEC Mentor Workspace',
            'is_active': True,
        }
    )


def unseed_teacher_codes(apps, schema_editor):
    TeacherAccessCode = apps.get_model('core', 'TeacherAccessCode')
    TeacherAccessCode.objects.filter(code='Mentor-VEC').delete()


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0012_project_grade_project_submitted_at_and_more'),
    ]

    operations = [
        migrations.RunPython(seed_teacher_codes, unseed_teacher_codes),
    ]

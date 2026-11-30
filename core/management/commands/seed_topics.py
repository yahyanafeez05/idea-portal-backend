import csv
from pathlib import Path

from django.core.management.base import BaseCommand

from core.models import Topic


class Command(BaseCommand):
    help = 'Add the portal topics that are missing. Existing topics are left unchanged.'

    def handle(self, *args, **options):
        source = Path(__file__).resolve().parents[2] / 'data' / 'topics.csv'
        added = 0
        with source.open(encoding='utf-8', newline='') as handle:
            for row in csv.DictReader(handle):
                _, created = Topic.objects.get_or_create(case_code=row['Case'], defaults={
                    'title': row['Title'], 'domain': row['Domain'], 'level': row['Level']})
                added += created
        self.stdout.write(f'{added} topics added, {Topic.objects.count()} in total.')

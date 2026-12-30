import django.contrib.postgres.fields
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("api", "0100_attack_paths_tmp_db_reap_periodic_task"),
    ]

    operations = [
        migrations.AlterField(
            model_name="muterule",
            name="finding_uids",
            field=django.contrib.postgres.fields.ArrayField(
                base_field=models.TextField(),
                help_text="List of finding UIDs to mute",
                size=None,
            ),
        ),
    ]

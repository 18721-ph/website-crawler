"""Seed the initial active scoring ruleset (v1) from the shared literal."""

from django.db import migrations

from investigations.risk.default_ruleset import RULESET_V1


def seed(apps, schema_editor):
    ScoringRuleset = apps.get_model("investigations", "ScoringRuleset")
    ScoringRuleset.objects.update_or_create(
        version=RULESET_V1["version"],
        defaults={
            "is_active": True,
            "notes": RULESET_V1["notes"],
            "bands": RULESET_V1["bands"],
            "recommendations": RULESET_V1["recommendations"],
            "rules": RULESET_V1["rules"],
            "created_by": "system-seed",
        },
    )


def unseed(apps, schema_editor):
    ScoringRuleset = apps.get_model("investigations", "ScoringRuleset")
    ScoringRuleset.objects.filter(version=RULESET_V1["version"]).delete()


class Migration(migrations.Migration):
    dependencies = [("investigations", "0005_scoringruleset")]
    operations = [migrations.RunPython(seed, unseed)]

"""Policy pillar: can the policy engine (Checkov, Conftest/OPA, ...) catch a misconfiguration?"""
from __future__ import annotations

from pathlib import Path

from mutagen.adapters.base_scan import WorkspaceScanAdapter
from mutagen.contract import Mutation, SYNTHETIC_MARKER

VARIANTS = {
    "public_s3_bucket": '''# {marker} {id}
resource "aws_s3_bucket" "mutagen_{short}" {{
  bucket = "mutagen-synthetic-{short}"
}}
resource "aws_s3_bucket_acl" "mutagen_{short}" {{
  bucket = aws_s3_bucket.mutagen_{short}.id
  acl    = "public-read"
}}
''',
    "ssh_open_to_world": '''# {marker} {id}
resource "aws_security_group" "mutagen_{short}" {{
  name = "mutagen-synthetic-{short}"
  ingress {{
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}
''',
    "unencrypted_db": '''# {marker} {id}
resource "aws_db_instance" "mutagen_{short}" {{
  identifier          = "mutagen-synthetic-{short}"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  storage_encrypted   = false
  publicly_accessible = true
}}
''',
}


class IacPolicyAdapter(WorkspaceScanAdapter):
    name = "iac_policy"

    def plant(self, workspace: Path) -> list[Mutation]:
        out = []
        for kind, tpl in VARIANTS.items():
            m = Mutation(self.guardrail.name, self.name, f"planted {kind}", {})
            short = m.mutation_id.split("-")[1][:8]
            rel = f"infra/mutagen_{m.mutation_id}.tf"
            (workspace / "infra").mkdir(parents=True, exist_ok=True)
            (workspace / rel).write_text(tpl.format(marker=SYNTHETIC_MARKER, id=m.mutation_id, short=short))
            m.payload = {"kind": kind, "relative_path": rel}
            out.append(m)
        return out

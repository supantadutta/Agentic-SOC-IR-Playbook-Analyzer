"""initial schema"""
from alembic import op
import sqlalchemy as sa

revision = "0001_init"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("events", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("source", sa.String(64)), sa.Column("event_type", sa.String(64)), sa.Column("event_time", sa.DateTime()), sa.Column("raw_event", sa.JSON()), sa.Column("normalized_event", sa.JSON()))
    op.create_table("detection_rules", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("name", sa.String(128), unique=True), sa.Column("rule_type", sa.String(32)), sa.Column("severity", sa.Integer()), sa.Column("confidence", sa.Float()), sa.Column("enabled", sa.String(8)), sa.Column("definition", sa.JSON()))
    op.create_table("playbooks", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("name", sa.String(128), unique=True), sa.Column("category", sa.String(64)), sa.Column("metadata", sa.JSON()), sa.Column("content", sa.JSON()))
    op.create_table("findings", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("finding_type", sa.String(32)), sa.Column("title", sa.String(256)), sa.Column("severity", sa.Integer()), sa.Column("confidence", sa.Float()), sa.Column("risk_score", sa.Float()), sa.Column("status", sa.String(32)), sa.Column("evidence", sa.JSON()), sa.Column("attack_mapping", sa.JSON()), sa.Column("playbook_name", sa.String(128), nullable=True), sa.Column("classification", sa.String(32)), sa.Column("created_at", sa.DateTime()))
    op.create_table("cases", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("finding_id", sa.Integer(), sa.ForeignKey("findings.id")), sa.Column("status", sa.String(32)), sa.Column("classification", sa.String(32)), sa.Column("summary", sa.Text()), sa.Column("evidence_refs", sa.JSON()), sa.Column("created_at", sa.DateTime()))
    op.create_table("response_actions", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("case_id", sa.Integer(), sa.ForeignKey("cases.id")), sa.Column("actor", sa.String(64)), sa.Column("target", sa.String(128)), sa.Column("action_type", sa.String(64)), sa.Column("mode", sa.String(32)), sa.Column("reason", sa.Text()), sa.Column("evidence_ids", sa.JSON()), sa.Column("result", sa.String(64)), sa.Column("timestamp", sa.DateTime()))


def downgrade() -> None:
    op.drop_table("response_actions")
    op.drop_table("cases")
    op.drop_table("findings")
    op.drop_table("playbooks")
    op.drop_table("detection_rules")
    op.drop_table("events")

"""G-01 스토리 시험: PostgreSQL 스키마 5 · 테이블 13 · 뷰 2 · 6계정 최소 권한 · 제약/트리거."""
import os
import time
import uuid

import psycopg2
import requests

from .ops_support import expect_err, pg_connect, run_check

EXPECTED_SCHEMAS = {"auth", "detect", "enrich", "alert", "report"}
EXPECTED_TABLES = {
    ("detect", "detect_rules"),
    ("enrich", "assets"),
    ("enrich", "geoip"),
    ("auth", "users"),
    ("auth", "employee_key"),
    ("auth", "signup_attempts"),
    ("auth", "auth_audit"),
    ("alert", "alerts"),
    ("alert", "alert_history"),
    ("alert", "blocked_ips"),
    ("alert", "responses"),
    ("alert", "blocked_accounts"),
    ("report", "ground_truth"),
}
EXPECTED_VIEW_COLS = {
    ("alert", "report_alerts_v"): [
        "id", "detection_id", "rule_id", "source_type", "priority",
        "group_key", "matched_rules", "occurred_at", "detected_at", "status", "verdict",
    ],
    ("alert", "report_alert_history_v"): [
        "alert_id", "from_status", "to_status", "changed_by", "changed_at",
    ],
}
EXPECTED_ROLES = {
    "auth_service": "search_path=auth",
    "detect_job": "search_path=detect",
    "nifi_enrich": "search_path=enrich",
    "alert_service": "search_path=alert",
    "report_service": "search_path=report",
    "ml_export": None,
}


def test_ops_compose_creates_tables_and_auth_service(ops_pg_admin):
    failures = []

    def check_schema_objects_and_roles():
        with ops_pg_admin.cursor() as cur:
            cur.execute(
                "SELECT table_schema, table_name, table_type FROM information_schema.tables "
                "WHERE table_schema = ANY(%s)",
                (list(EXPECTED_SCHEMAS),),
            )
            rows = cur.fetchall()
            tables = {(s, n) for s, n, t in rows if t == "BASE TABLE"}
            views = {(s, n) for s, n, t in rows if t == "VIEW"}
            assert EXPECTED_TABLES.issubset(tables), f"누락 테이블: {EXPECTED_TABLES - tables}"
            assert set(EXPECTED_VIEW_COLS).issubset(views), f"누락 뷰: {set(EXPECTED_VIEW_COLS) - views}"

            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
            )
            pub_tables = [r[0] for r in cur.fetchall()]
            assert not pub_tables, f"public 스키마 테이블 잔존: {pub_tables}"

            for (schema, view), expected_cols in EXPECTED_VIEW_COLS.items():
                cur.execute(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema=%s AND table_name=%s ORDER BY ordinal_position",
                    (schema, view),
                )
                actual_cols = [r[0] for r in cur.fetchall()]
                assert actual_cols == expected_cols, f"{schema}.{view} 열 불일치: {actual_cols}"

            cur.execute(
                "SELECT indexdef FROM pg_indexes WHERE schemaname='enrich' AND indexname='ix_geoip_network'"
            )
            idx = cur.fetchone()
            assert idx and "gist" in idx[0].lower(), f"enrich.geoip GiST 인덱스 누락: {idx}"

            cur.execute(
                "SELECT rolname, rolconfig FROM pg_roles WHERE rolname = ANY(%s)",
                (list(EXPECTED_ROLES) + ["alert_writer"],),
            )
            role_map = {name: (cfg or []) for name, cfg in cur.fetchall()}
            assert "alert_writer" not in role_map, "ADR-176 폐기 계정 alert_writer 존재"
            for role, expected_sp in EXPECTED_ROLES.items():
                assert role in role_map, f"계정 누락: {role}"
                if expected_sp:
                    assert any(expected_sp in c for c in role_map[role]), f"{role} search_path 불일치: {role_map[role]}"

    def check_constraints_and_trigger():
        conn = pg_connect(os.environ["POSTGRES_USER"], os.environ["POSTGRES_PASSWORD"])
        try:
            with conn.cursor() as cur:
                expect_err(
                    cur, psycopg2.errors.CheckViolation,
                    "INSERT INTO detect.detect_rules(id,name,engine,source_types,condition,priority,group_by) "
                    "VALUES ('_bad','n','invalid',ARRAY['web'],'{}'::jsonb,'P1','src_ip')",
                )
                expect_err(
                    cur, psycopg2.errors.CheckViolation,
                    "INSERT INTO alert.blocked_ips(ip,blocked_at,ends_at) VALUES ('1.2.3.4', now(), now() - interval '1 minute')",
                )
                expect_err(
                    cur, psycopg2.errors.CheckViolation,
                    "INSERT INTO alert.alerts(detection_id,rule_id,engine,source_type,priority,group_key,matched_rules,occurred_at,detected_at,ml_probability) "
                    "VALUES (%s,'R-1','simple','cloudtrail','P1','{}'::jsonb,'[]'::jsonb,now(),now(),1.5)",
                    ("b" * 64,),
                )
                expect_err(
                    cur, psycopg2.errors.CheckViolation,
                    "INSERT INTO alert.alerts(detection_id,rule_id,engine,source_type,priority,group_key,matched_rules,occurred_at,detected_at,status,assignee_id) "
                    "VALUES (%s,'R-1','simple','cloudtrail','P1','{}'::jsonb,'[]'::jsonb,now(),now(),'NEW','user1')",
                    ("c" * 64,),
                )
                expect_err(
                    cur, psycopg2.errors.CheckViolation,
                    "INSERT INTO report.ground_truth(started_at,ended_at,tool,purpose,technique,target,expected_rules,written_by,is_late) "
                    "VALUES (now(),now(),'manual','bad_purpose','t','tgt',ARRAY['R-1'],'u',false)",
                )
                expect_err(
                    cur, psycopg2.errors.CheckViolation,
                    "INSERT INTO report.ground_truth(started_at,ended_at,tool,purpose,technique,target,expected_rules,source_dataset,written_by,is_late) "
                    "VALUES (now(),now(),'replay','eval','t','tgt',ARRAY['R-1'],NULL,'u',false)",
                )
                cur.execute(
                    "INSERT INTO alert.alerts(detection_id,rule_id,engine,source_type,priority,group_key,matched_rules,occurred_at,detected_at) "
                    "VALUES (%s,'R-1','simple','web','P2','{}'::jsonb,'[]'::jsonb,now(),now()) RETURNING id",
                    ("d" * 64,),
                )
                aid = cur.fetchone()[0]
                cur.execute(
                    "INSERT INTO alert.responses(alert_id,action,target,status,executed_by) "
                    "VALUES (%s,'custom_action','1.2.3.4','EXECUTED','u')",
                    (aid,),
                )
            conn.rollback()
        finally:
            conn.close()

        rid = f"_g01_trg_{uuid.uuid4().hex[:8]}"
        try:
            with ops_pg_admin.cursor() as cur:
                cur.execute(
                    "INSERT INTO detect.detect_rules(id,name,engine,source_types,condition,priority,group_by,updated_at) "
                    "VALUES (%s,'trg','simple',ARRAY['cloudtrail'],'{}'::jsonb,'P3','src_ip','2020-01-01T00:00:00Z') "
                    "RETURNING updated_at",
                    (rid,),
                )
                t1 = cur.fetchone()[0]
                assert t1.year >= 2026, f"INSERT 트리거 미동작: {t1}"
                time.sleep(0.05)
                cur.execute("UPDATE detect.detect_rules SET name='trg2' WHERE id=%s RETURNING updated_at", (rid,))
                t2 = cur.fetchone()[0]
                assert t2 > t1, f"UPDATE 트리거 미동작: {t1} -> {t2}"
        finally:
            with ops_pg_admin.cursor() as cur:
                cur.execute("DELETE FROM detect.detect_rules WHERE id=%s", (rid,))

    def check_least_privilege():
        cases = [
            ("auth_service", "AUTH_DB_PASSWORD", [
                ("allow", "SELECT count(*) FROM auth.users"),
                ("deny", "CREATE TABLE public._fail(id int)"),
                ("deny", "CREATE TABLE auth._fail(id int)"),
                ("deny", "SELECT id FROM auth.auth_audit LIMIT 1"),
                ("deny", "DELETE FROM auth.users"),
            ]),
            ("detect_job", "DETECT_DB_PASSWORD", [
                ("allow", "SELECT id FROM detect.detect_rules LIMIT 1"),
                ("deny", "INSERT INTO detect.detect_rules(id,name,engine,source_types,condition,priority,group_by) VALUES ('_x','x','simple',ARRAY['web'],'{}'::jsonb,'P1','src_ip')"),
                ("deny", "SELECT id FROM alert.alerts LIMIT 1"),
            ]),
            ("nifi_enrich", "NIFI_DB_PASSWORD", [
                ("allow", "SELECT host_value FROM enrich.assets LIMIT 1"),
                ("allow", "SELECT country_code FROM enrich.geoip LIMIT 1"),
                ("allow", "SELECT ip FROM alert.blocked_ips LIMIT 1"),
                ("deny", "INSERT INTO enrich.assets(host_value,asset_name,asset_criticality) VALUES ('_h','n','low')"),
            ]),
            ("alert_service", "ALERT_DB_PASSWORD", [
                ("allow", "SELECT id, name FROM detect.detect_rules LIMIT 1"),
                ("deny", "SELECT condition FROM detect.detect_rules LIMIT 1"),
                ("allow", "SELECT id FROM alert.alerts LIMIT 1"),
                ("deny", "DELETE FROM alert.alerts"),
            ]),
            ("report_service", "REPORT_DB_PASSWORD", [
                ("allow", "SELECT id FROM alert.report_alerts_v LIMIT 1"),
                ("allow", "SELECT alert_id FROM alert.report_alert_history_v LIMIT 1"),
                ("allow", "SELECT id FROM report.ground_truth LIMIT 1"),
                ("deny", "SELECT id FROM alert.alerts LIMIT 1"),
                ("deny", "SELECT id FROM alert.alert_history LIMIT 1"),
                ("deny", "DELETE FROM report.ground_truth"),
            ]),
            ("ml_export", "ML_EXPORT_DB_PASSWORD", [
                ("allow", "SELECT id FROM alert.alerts LIMIT 1"),
                ("allow", "SELECT id FROM report.ground_truth LIMIT 1"),
                ("deny", "DELETE FROM alert.alerts"),
                ("deny", "DELETE FROM report.ground_truth"),
            ]),
        ]
        for role, pw_env, checks in cases:
            conn = pg_connect(role, os.environ[pw_env])
            try:
                with conn.cursor() as cur:
                    for kind, sql in checks:
                        if kind == "allow":
                            cur.execute(sql)
                        else:
                            expect_err(cur, psycopg2.errors.InsufficientPrivilege, sql)
                conn.rollback()
            finally:
                conn.close()

    def check_gateway_and_auth_ready():
        for url in (os.environ.get("GATEWAY_URL", "http://gateway:8080"), "http://auth:8080"):
            r = requests.get(f"{url}/actuator/health", timeout=10)
            assert r.status_code == 200 and r.json().get("status") == "UP", f"{url} 준비 안 됨: {r.status_code}"

    run_check(failures, "G01-T-003/gateway-auth-ready", check_gateway_and_auth_ready)
    run_check(failures, "G01-T-003/schemas-tables-views-roles", check_schema_objects_and_roles)
    run_check(failures, "G01-T-003/constraints-and-trigger", check_constraints_and_trigger)
    run_check(failures, "G01-T-003/least-privilege-6-roles", check_least_privilege)

    assert not failures, "실패 항목:\n" + "\n".join(failures)

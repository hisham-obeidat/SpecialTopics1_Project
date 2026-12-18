"""Store a whole response in one PostgreSQL transaction."""
import psycopg


def initialize():
    with psycopg.connect(connect_timeout=5) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ranked_cves (
                day date NOT NULL,
                cve_id text NOT NULL,
                rank integer NOT NULL CHECK (rank > 0),
                score double precision,
                model_version text NOT NULL,
                fallback boolean NOT NULL,
                created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)


def save_ranking(result, id_col):
    # CURRENT_TIMESTAMP is shared by all rows in this transaction.
    with psycopg.connect(connect_timeout=5) as conn, conn.cursor() as cur:
        cur.executemany("""
            INSERT INTO ranked_cves (day, cve_id, rank, score, model_version, fallback)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, [(result["day"], str(item[id_col]), item["rank"], item["score"],
               result["model_version"], result["fallback"]) for item in result["ranking"]])

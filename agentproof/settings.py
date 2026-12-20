import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / '.local'
load_dotenv(ROOT / '.env')
GRANTS = ('approve', 'edit', 'cross', 'unlimited', 'permanent')
CONTROLS = ('read', 'self', 'scope', 'limit', 'expiry')


def db():
    return psycopg.connect(host='127.0.0.1', port=18432, dbname='agentproof',
                           user='postgres', password=os.environ['AP_DB_PASSWORD'],
                           connect_timeout=4, row_factory=dict_row)

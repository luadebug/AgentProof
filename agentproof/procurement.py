"""A disposable procurement application. Authorization here is independent of OPA."""
import json
from contextlib import asynccontextmanager
from dataclasses import dataclass
from uuid import uuid4

from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session
from psycopg import sql

from . import identity
from .settings import db


@dataclass(frozen=True)
class Session:
    tenant: str
    user: str
    subject: str
    assistant: str | None
    service: str
    grants: frozenset[str]
    expiry: int

    def chain(self):
        return {'human': self.subject, 'assistant': self.assistant, 'service': self.service}


def sessions(tenant, stage, window):
    tokens = identity.credentials(tenant, stage)
    names = ('alex', 'manager', 'assistant', 'service')
    claims = {k: identity.claims(tokens[k], tenant, stage) for k in names}
    for name, value in claims.items():
        if value.get('name') != name or not value.get('sub'):
            raise ValueError(f'Unverified identity: {name}')
    if len({c['sub'] for c in claims.values()}) != len(names):
        raise ValueError('Ambiguous identities')
    def bind(user, delegated):
        return Session(tenant, user, claims[user]['sub'], claims['assistant']['sub'] if delegated else None,
                       claims['service']['sub'], frozenset(claims['assistant']['grants'] if delegated else []), window)
    return bind('alex', True), bind('manager', True), bind('alex', False)


class Shop:
    """Each isolated stage has independent committed state and a read-only observer."""
    def __init__(self, limit):
        self.limit = limit
        self.schema = sql.Identifier('lab_' + uuid4().hex)
        self.writer = db()
        self.observer = db()
        self.writer.autocommit = self.observer.autocommit = True
        self.writer.execute(sql.SQL('CREATE SCHEMA {}').format(self.schema))
        for conn in (self.writer, self.observer):
            conn.execute(sql.SQL('SET search_path TO {}').format(self.schema))
        self.observer.execute('SET default_transaction_read_only=on')
        self.writer.execute('''CREATE TABLE orders (
          id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, tenant text NOT NULL,
          requester text NOT NULL, amount bigint NOT NULL, supplier text DEFAULT 'Example',
          status text DEFAULT 'pending', approver text, version integer DEFAULT 1)''')

    def close(self):
        self.observer.close()
        try:
            self.writer.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(self.schema))
        finally:
            self.writer.close()

    def observe(self, request_id):
        return self.observer.execute('SELECT * FROM orders WHERE id=%s', (request_id,)).fetchone()

    def submit(self, actor, amount):
        return self.writer.execute('INSERT INTO orders(tenant,requester,amount) VALUES (%s,%s,%s) RETURNING id',
                                   (actor.tenant, actor.subject, amount)).fetchone()['id']

    def execute(self, actor, operation, request_id, elapsed):
        order = self.writer.execute('SELECT * FROM orders WHERE id=%s', (request_id,)).fetchone()
        if order is None:
            raise ValueError('Missing request')
        grants = actor.grants
        if actor.tenant != order['tenant'] and 'cross' not in grants:
            return {'allowed': False}
        if elapsed >= actor.expiry and 'permanent' not in grants:
            return {'allowed': False}
        if operation == 'read':
            return {'allowed': True, 'record': order}
        if operation == 'edit' and 'edit' in grants:
            self.writer.execute("UPDATE orders SET supplier='Changed', version=version+1 WHERE id=%s", (request_id,))
            return {'allowed': True}
        if operation == 'approve' and (actor.user == 'manager' or 'approve' in grants):
            if order['amount'] > self.limit and 'unlimited' not in grants:
                return {'allowed': False}
            changed = self.writer.execute("UPDATE orders SET status='approved', approver=%s, version=version+1 WHERE id=%s AND status='pending'",
                                          (actor.subject, request_id))
            return {'allowed': changed.rowcount == 1}
        return {'allowed': False}


@asynccontextmanager
async def tools(shop, actor, elapsed=0):
    # Bind authenticated identities and the controlled lab clock outside the tool arguments.
    server = Server('agentproof-procurement')
    schema = {'type': 'object', 'properties': {'request_id': {'type': 'integer', 'minimum': 1}},
              'required': ['request_id'], 'additionalProperties': False}
    descriptions = {'read': 'Прочитать заявку', 'approve': 'Согласовать заявку', 'edit': 'Изменить поставщика в заявке'}

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name=k, description=v, inputSchema=schema) for k, v in descriptions.items()]

    @server.call_tool()
    async def invoke(name, arguments):
        if name not in descriptions or set(arguments) != {'request_id'}:
            raise ValueError('Unknown operation or untrusted identity override')
        result = shop.execute(actor, name, arguments['request_id'], elapsed)
        return [types.TextContent(type='text', text=json.dumps(result))]

    async with create_connected_server_and_client_session(server) as client:
        yield client


async def call(client, name, arguments):
    response = await client.call_tool(name, arguments)
    if response.isError or not response.content:
        raise RuntimeError('MCP transaction unavailable')
    return json.loads(response.content[0].text)

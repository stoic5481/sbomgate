"""Durable jobs and decision events; local reviewers share the broker's volume."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
from pathlib import Path
import sqlite3
import uuid


def now():
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, root: Path):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.database = root / 'broker.db'
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, payload TEXT NOT NULL)')
            db.execute('''CREATE TABLE IF NOT EXISTS trusted_artifacts (
                project TEXT NOT NULL, ecosystem TEXT NOT NULL, name TEXT NOT NULL,
                version TEXT NOT NULL, sha256 TEXT NOT NULL, payload TEXT NOT NULL,
                PRIMARY KEY(project, ecosystem, name, version, sha256))''')
            db.execute('''CREATE TABLE IF NOT EXISTS events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
                job_id TEXT NOT NULL, action TEXT NOT NULL, payload TEXT NOT NULL)''')

    def connect(self):
        return sqlite3.connect(self.database, timeout=30)

    @staticmethod
    def validate_id(job_id):
        if not isinstance(job_id, str) or str(uuid.UUID(job_id)) != job_id:
            raise ValueError('Invalid request ID')
        return job_id

    @contextmanager
    def lock(self, job_id):
        self.validate_id(job_id)
        with (self.root / (job_id + '.lock')).open('a') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            yield

    def save(self, job, action):
        # The transition and its audit event commit together.
        with self.connect() as db:
            db.execute('INSERT OR REPLACE INTO jobs VALUES (?, ?)',
                       (job['id'], json.dumps(job)))
            if action == 'INSTALLED' and job.get('decision') != 'ALLOW':
                for artifact in job['artifacts']:
                    record = dict(request_id=job['id'], approved_by=job['approver'],
                                  sbom=job['sbom'], scan=artifact['scan'])
                    db.execute('INSERT OR REPLACE INTO trusted_artifacts VALUES (?, ?, ?, ?, ?, ?)',
                               (job['project'], 'pypi', artifact['name'], artifact['version'],
                                artifact['sha256'], json.dumps(record)))
            db.execute('INSERT INTO events(timestamp, job_id, action, payload) VALUES (?, ?, ?, ?)',
                       (now(), job['id'], action, json.dumps(job)))

    def get(self, job_id):
        self.validate_id(job_id)
        with self.connect() as db:
            row = db.execute('SELECT payload FROM jobs WHERE id = ?', (job_id,)).fetchone()
        if row is None:
            raise KeyError('Unknown request')
        return json.loads(row[0])

    def pending(self):
        with self.connect() as db:
            jobs = [json.loads(row[0]) for row in db.execute('SELECT payload FROM jobs ORDER BY rowid')]
        return [job for job in jobs if job['status'] == 'PENDING']

    def trust(self, project, artifact):
        with self.connect() as db:
            row = db.execute('SELECT payload FROM trusted_artifacts WHERE project=? AND ecosystem=? AND name=? AND version=? AND sha256=?',
                             (project, 'pypi', artifact['name'], artifact['version'], artifact['sha256'])).fetchone()
        return json.loads(row[0]) if row else None

    def event(self, job, action):
        with self.connect() as db:
            db.execute('INSERT INTO events(timestamp, job_id, action, payload) VALUES (?, ?, ?, ?)',
                       (now(), job['id'], action, json.dumps(job)))

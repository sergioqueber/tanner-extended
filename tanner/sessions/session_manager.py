import logging

import aioredis

from tanner.sessions.session import Session
from tanner.sessions.session_analyzer import SessionAnalyzer


class SessionManager:
    def __init__(self, loop=None):
        self.sessions = {}
        self.analyzer = SessionAnalyzer(loop=loop)
        self.logger = logging.getLogger(__name__)

    async def add_or_update_session(self, raw_data, redis_client):

        # handle raw data
        valid_data = self.validate_data(raw_data)
        # push snare uuid into redis.
        await redis_client.sadd("snare_ids", *[valid_data["uuid"]])
        sensor = valid_data["uuid"]
        token = valid_data["cookies"].get("sess_uuid")
        key = (sensor, token) if isinstance(token, str) else None
        profiled = valid_data.get("application_profile") == "snapshot-v1" and isinstance(valid_data.get("profile_visitor"), str)
        if profiled:
            key = (sensor, "snapshot-v1", valid_data["profile_visitor"])
        session = self.sessions.get(key)
        if session is not None and not session.is_expired():
            session.update_session(valid_data)
        else:
            if profiled and session is not None:
                self.sessions[(sensor, session.get_uuid(), "expired")] = session
            session = Session(valid_data)
            if not profiled:
                key = (sensor, session.get_uuid())
            self.sessions[key] = session
        return session, key

    @staticmethod
    def validate_data(data):
        if "peer" not in data:
            peer = dict(ip=None, port=None)
            data["peer"] = peer

        data["headers"] = dict((k.lower(), v) for k, v in data["headers"].items())
        if "user-agent" not in data["headers"]:
            data["headers"]["user-agent"] = None
        if "path" not in data:
            data["path"] = None
        if "uuid" not in data:
            data["uuid"] = None
        if "status" not in data:
            data["status"] = 200 if "error" not in data else 500
        if "cookies" not in data:
            data["cookies"] = dict(sess_uuid=None)
        if "cookies" in data and "sess_uuid" not in data["cookies"]:
            data["cookies"]["sess_uuid"] = None

        return data

    async def delete_old_sessions(self, redis_client):
        id_for_deletion = [sess_id for sess_id, sess in self.sessions.items() if sess.is_expired()]
        for sess_id in id_for_deletion:
            expired = self.sessions[sess_id]
            if not expired.is_expired():
                continue
            is_deleted = await self.delete_session(expired, redis_client)
            if is_deleted and self.sessions.get(sess_id) is expired:
                del self.sessions[sess_id]

    async def delete_sessions_on_shutdown(self, redis_client):
        id_for_deletion = list(self.sessions.keys())

        for sess_id in id_for_deletion:
            is_deleted = await self.delete_session(self.sessions[sess_id], redis_client)
            if is_deleted:
                del self.sessions[sess_id]

        try:
            assert len(self.sessions) == 0
        except AssertionError:
            self.logger.exception("Not all sessions were moved to the storage!")

    async def delete_session(self, sess, redis_client):
        await sess.remove_associated_db()
        if sess.associated_env is not None:
            await sess.remove_associated_env()
        try:
            await redis_client.set(sess.get_uuid(), sess.to_json())
            await self.analyzer.analyze(sess.get_uuid(), redis_client)
        except aioredis.ConnectionError as redis_error:
            self.logger.exception("Error connect to redis, session stay in memory. %s", redis_error)
            return False
        else:
            return True

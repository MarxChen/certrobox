"""Channels between the console and a crx-agent (M4 WP-1, M4-Q02).

``Channel.submit`` sends a job and returns the agent's result. Whatever the channel, the job
crosses it as JSON: the console never hands the agent a Python object.

``LocalChannel`` is mode A's local channel: the agent runs inside the worker process. The job is
serialized with its secrets (``REVEAL``) and parsed again on the agent's side, in memory only:
never through Valkey, a file or a log. The arq job that starts a push carries only the push
job's id (WP-2); the worker reads the database, decrypts with ``app.vault`` and builds the
message. From M5 a WebSocket channel replaces this, with the message encrypted for the agent.
"""

from typing import Protocol

from app.agent.protocol import JobMessage, ResultMessage
from app.agent.runner import Agent
from app.agent.secrets import REVEAL


class Channel(Protocol):
    async def submit(self, job: JobMessage) -> ResultMessage: ...


class LocalChannel:
    def __init__(self, agent: Agent) -> None:
        self._agent = agent

    async def submit(self, job: JobMessage) -> ResultMessage:
        raw = job.model_dump_json(context={REVEAL: True})
        try:
            answer = await self._agent.handle(raw)
        finally:
            del raw
            # The console's copy: the agent wiped its own when the job ended.
            job.wipe()
        return ResultMessage.model_validate_json(answer)

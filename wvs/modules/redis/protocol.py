"""
Redis RESP2 协议最小实现（纯标准库）。

仅实现服务探测/利用所需的 RESP2 编解码与异步 TCP 客户端，不依赖第三方库，
便于在 Redis 检测模块、利用模块与 ExploitEngine 中复用。
"""

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, List, Optional, Union

logger = logging.getLogger(__name__)

CRLF = b"\r\n"
DEFAULT_REDIS_PORT = 6379

# 防御恶意/异常服务端：限制单条 bulk/数组规模与嵌套深度
MAX_BULK_BYTES = 8 * 1024 * 1024
MAX_ARRAY_ITEMS = 10000
MAX_REPLY_DEPTH = 5
MAX_LINE_BYTES = 64 * 1024


class RedisProtocolError(Exception):
    """RESP 协议解析失败或连接状态异常。"""


@dataclass
class RedisErrorReply:
    """RESP 错误回复（`-ERR ...` / `-NOAUTH ...`）。"""

    message: str

    @property
    def code(self) -> str:
        parts = self.message.split()
        return parts[0].upper() if parts else ""

    def __str__(self) -> str:
        return f"-{self.message}"


RedisReply = Union[str, int, None, List[Any], RedisErrorReply]


def _to_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    return str(value).encode("utf-8", errors="replace")


def encode_command(*args: Any) -> bytes:
    """编码一条 RESP2 命令（数组 + bulk strings）。"""
    if not args:
        raise ValueError("Redis command must have at least one argument")
    chunks = [b"*" + str(len(args)).encode("ascii") + CRLF]
    for arg in args:
        data = _to_bytes(arg)
        chunks.append(b"$" + str(len(data)).encode("ascii") + CRLF)
        chunks.append(data)
        chunks.append(CRLF)
    return b"".join(chunks)


async def read_reply(reader: asyncio.StreamReader, depth: int = 0) -> RedisReply:
    """从流中读取并解析一条 RESP2 回复。"""
    if depth > MAX_REPLY_DEPTH:
        raise RedisProtocolError("RESP reply nesting too deep")
    try:
        line = await reader.readuntil(CRLF)
    except asyncio.IncompleteReadError as exc:
        raise RedisProtocolError("connection closed while reading reply") from exc
    except asyncio.LimitOverrunError as exc:
        raise RedisProtocolError("RESP line exceeds limit") from exc
    if len(line) > MAX_LINE_BYTES or not line.endswith(CRLF):
        raise RedisProtocolError("invalid RESP line")

    kind = line[:1]
    body = line[1:-2]

    if kind == b"+":
        return body.decode("utf-8", errors="replace")
    if kind == b"-":
        return RedisErrorReply(body.decode("utf-8", errors="replace"))
    if kind == b":":
        try:
            return int(body)
        except ValueError as exc:
            raise RedisProtocolError(f"invalid RESP integer: {body!r}") from exc
    if kind == b"$":
        try:
            length = int(body)
        except ValueError as exc:
            raise RedisProtocolError(f"invalid bulk length: {body!r}") from exc
        if length == -1:
            return None
        if length < 0 or length > MAX_BULK_BYTES:
            raise RedisProtocolError(f"bulk length out of range: {length}")
        try:
            data = await reader.readexactly(length + len(CRLF))
        except asyncio.IncompleteReadError as exc:
            raise RedisProtocolError("connection closed while reading bulk payload") from exc
        if not data.endswith(CRLF):
            raise RedisProtocolError("bulk payload missing CRLF terminator")
        return data[:-2].decode("utf-8", errors="replace")
    if kind == b"*":
        try:
            count = int(body)
        except ValueError as exc:
            raise RedisProtocolError(f"invalid array length: {body!r}") from exc
        if count == -1:
            return None
        if count < 0 or count > MAX_ARRAY_ITEMS:
            raise RedisProtocolError(f"array length out of range: {count}")
        items: List[RedisReply] = []
        for _ in range(count):
            items.append(await read_reply(reader, depth + 1))
        return items

    raise RedisProtocolError(f"unknown RESP prefix: {kind!r}")


def parse_info(text: str) -> dict:
    """解析 INFO 输出为 key -> value（忽略 `# Section` 注释行）。"""
    info = {}
    if not isinstance(text, str):
        return info
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        info[key.strip()] = value.strip()
    return info


class RedisConnection:
    """单连接 RESP2 客户端（支持 TCP/TLS，连接级超时）。"""

    def __init__(
        self,
        host: str,
        port: int = DEFAULT_REDIS_PORT,
        connect_timeout: float = 3.0,
        command_timeout: float = 5.0,
        use_tls: bool = False,
        verify_ssl: bool = True,
    ):
        self.host = host
        self.port = int(port)
        self.connect_timeout = float(connect_timeout)
        self.command_timeout = float(command_timeout)
        self.use_tls = bool(use_tls)
        self.verify_ssl = bool(verify_ssl)
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None

    @property
    def connected(self) -> bool:
        return self._reader is not None and self._writer is not None

    async def connect(self) -> None:
        """建立 TCP/TLS 连接（不发送任何数据）。"""
        ssl_ctx = None
        if self.use_tls:
            import ssl

            ssl_ctx = ssl.create_default_context()
            if not self.verify_ssl:
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
        coro = asyncio.open_connection(
            self.host,
            self.port,
            ssl=ssl_ctx,
            server_hostname=self.host if ssl_ctx is not None else None,
        )
        self._reader, self._writer = await asyncio.wait_for(coro, timeout=self.connect_timeout)

    async def execute(self, *args: Any) -> RedisReply:
        """发送一条命令并读取一条回复；异常时关闭连接。"""
        if not self.connected or self._writer is None or self._reader is None:
            raise RedisProtocolError("not connected")
        payload = encode_command(*args)
        try:
            self._writer.write(payload)
            await asyncio.wait_for(self._writer.drain(), timeout=self.command_timeout)
            return await asyncio.wait_for(read_reply(self._reader), timeout=self.command_timeout)
        except BaseException:
            # 含 CancelledError：避免取消时泄漏连接，随后统一关闭并传播
            await self.close()
            raise

    async def close(self) -> None:
        writer = self._writer
        self._reader = None
        self._writer = None
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - 关闭阶段异常可忽略
                pass

    async def __aenter__(self) -> "RedisConnection":
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

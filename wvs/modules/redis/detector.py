"""
Redis 服务检测与利用模块（lite / service_only）。

不依赖 HTTP 语义，直接对目标主机的 Redis 端口（默认 6379，可配置 ports）建立
TCP/TLS 连接，使用 RESP2 协议进行服务指纹识别与漏洞验证：

  1. 未授权访问：PING -> PONG 且 INFO 可读（未启用认证 / 未限制来源）
     - 只读采集：redis_version / os / CONFIG GET dir,dbfilename / DBSIZE / SCAN 样本
     - 若 CONFIG GET 可用（默认配置下等价于 CONFIG SET 可用），严重级别提升为 CRITICAL
  2. 弱口令：返回 NOAUTH 时用有限小字典尝试 AUTH（max_password_attempts 限制）
  3. 可选利用（默认关闭；需 modules.redis.exploit.enabled=true，
     写操作额外要求环境变量 RAYSCAN_ENABLE_EXPLOIT=1）：
     webshell / ssh_key / cron / replica / read

检测结果只以响应证据为准（PONG / INFO 字段 / AUTH 回复），避免对非 Redis 服务误报。
"""

import logging
import os
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ...models import Confidence, ScanTarget, Severity, Vulnerability, VulnerabilityType
from ..base import DetectionModule, ModuleInfo, register_module
from .exploit import (
    DEFAULT_CRON_DIR,
    DEFAULT_CRON_FILENAME,
    DEFAULT_SSH_DIR,
    DEFAULT_WEBSHELL_CONTENT,
    DEFAULT_WEBSHELL_FILENAME,
    WRITE_ACTIONS,
    RedisExploiter,
    RedisExploitOutcome,
)
from .protocol import RedisConnection, RedisErrorReply, parse_info

logger = logging.getLogger("wvs.module.redis")

DEFAULT_PORTS = [6379]
COMMON_HTTP_PORTS = {80, 443, 8000, 8080, 8443, 8888, 9000}


def _is_noauth_error(reply: Any) -> bool:
    if not isinstance(reply, RedisErrorReply):
        return False
    msg = reply.message.upper()
    return "NOAUTH" in msg or "AUTHENTICATION REQUIRED" in msg


def _is_redis_info(reply: Any) -> bool:
    return isinstance(reply, str) and "redis_version" in parse_info(reply)


def _redis_url(host: str, port: int, use_tls: bool) -> str:
    scheme = "rediss" if use_tls else "redis"
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{scheme}://{host_part}:{port}"


@register_module
class RedisDetector(DetectionModule):
    """Redis 服务检测与利用（服务级模块，不参与 HTTP 逐端点调度）。"""

    # 由 ServiceDetectionStage 统一调度（每个目标 host 只执行一次，无需爬取产物）
    service_only = True

    @classmethod
    def get_info(cls) -> ModuleInfo:
        return ModuleInfo(
            name="redis",
            description="Redis 服务检测与利用（未授权访问/弱口令/配置与数据读取/可选写文件与主从复制利用）",
            author="RayScan Team",
            version="1.0.0",
            enabled_by_default=False,
            tags=["redis", "service", "unauthorized", "weak-password", "tcp", "exploit"],
            category="lite",
            priority=35,
        )

    def __init__(self, config=None, session=None):
        super().__init__(config, session)
        self._scanned_hosts: set = set()
        self._connect_timeout = 3.0
        self._command_timeout = 5.0
        self._max_keys_sample = 10
        self._max_port_probes = 8
        self._refresh_runtime_options()

    # ── 配置解析 ────────────────────────────────────────────────

    def _cfg_float(self, key: str, default: float, lo: float, hi: float) -> float:
        try:
            value = float(self.config.get(key, default))
        except (TypeError, ValueError):
            return default
        return max(lo, min(hi, value))

    def _cfg_int(self, key: str, default: int, lo: int, hi: int) -> int:
        try:
            value = int(self.config.get(key, default))
        except (TypeError, ValueError):
            return default
        return max(lo, min(hi, value))

    def _refresh_runtime_options(self) -> None:
        self._connect_timeout = self._cfg_float("modules.redis.connect_timeout", 3.0, 0.3, 30.0)
        self._command_timeout = self._cfg_float("modules.redis.command_timeout", 5.0, 0.5, 60.0)
        self._max_keys_sample = self._cfg_int("modules.redis.max_keys_sample", 10, 0, 100)
        self._max_port_probes = self._cfg_int("modules.redis.max_port_probes", 8, 1, 32)

    def _resolve_target(self, target: ScanTarget) -> Tuple[str, List[int], bool]:
        """从 ScanTarget.url 解析探测主机、候选端口与是否启用 TLS。"""
        raw = (target.url or "").strip()
        if not raw:
            return "", [], False
        parsed = urlparse(raw if "://" in raw else f"redis://{raw}")
        host = parsed.hostname or ""
        if not host:
            return "", [], False

        scheme = (parsed.scheme or "").lower()
        use_tls = scheme == "rediss"

        cfg_ports = self.config.get("modules.redis.ports", DEFAULT_PORTS)
        if isinstance(cfg_ports, (list, tuple)):
            raw_ports = list(cfg_ports)
        elif isinstance(cfg_ports, str):
            raw_ports = [part.strip() for part in cfg_ports.split(",") if part.strip()]
        else:
            raw_ports = [cfg_ports]

        ports: List[int] = []
        for item in raw_ports:
            try:
                port_num = int(item)
            except (TypeError, ValueError):
                continue
            if 0 < port_num < 65536 and port_num not in ports:
                ports.append(port_num)

        if parsed.port:
            if scheme in ("redis", "rediss"):
                ports = [parsed.port] + [p for p in ports if p != parsed.port]
            elif parsed.port not in COMMON_HTTP_PORTS and parsed.port not in ports:
                ports.insert(0, parsed.port)
        if scheme in ("redis", "rediss") and not parsed.port and not ports:
            ports = list(DEFAULT_PORTS)

        return host, ports[: self._max_port_probes], use_tls

    def _collect_exploit_params(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        def pick(env_key: str, cfg_key: str, default: Any = "") -> Any:
            env_val = os.environ.get(env_key)
            if env_val:
                return env_val
            val = cfg.get(cfg_key, default)
            return default if val is None else val

        return {
            "restore_config": bool(cfg.get("restore_config", True)),
            "ssh_dir": pick("RAYSCAN_REDIS_SSH_DIR", "ssh_dir", DEFAULT_SSH_DIR),
            "ssh_public_key": pick("RAYSCAN_REDIS_SSH_PUBKEY", "ssh_public_key", ""),
            "webshell_dir": pick("RAYSCAN_REDIS_WEBSHELL_DIR", "webshell_dir", ""),
            "webshell_filename": pick(
                "RAYSCAN_REDIS_WEBSHELL_FILENAME", "webshell_filename", DEFAULT_WEBSHELL_FILENAME
            ),
            "webshell_content": pick(
                "RAYSCAN_REDIS_WEBSHELL_CONTENT", "webshell_content", DEFAULT_WEBSHELL_CONTENT
            ),
            "cron_dir": pick("RAYSCAN_REDIS_CRON_DIR", "cron_dir", DEFAULT_CRON_DIR),
            "cron_filename": pick("RAYSCAN_REDIS_CRON_FILENAME", "cron_filename", DEFAULT_CRON_FILENAME),
            "cron_command": pick("RAYSCAN_REDIS_CRON_CMD", "cron_command", ""),
            "replica_host": pick("RAYSCAN_REDIS_REPLICA_HOST", "replica_host", ""),
            "replica_port": pick("RAYSCAN_REDIS_REPLICA_PORT", "replica_port", ""),
            "max_keys_sample": self._max_keys_sample,
        }

    def _resolve_exploit_plan(self) -> Optional[Tuple[str, Dict[str, Any]]]:
        """解析利用计划；未开启或无动作返回 None。写动作必须带 RAYSCAN_ENABLE_EXPLOIT=1。"""
        cfg = self.config.get("modules.redis.exploit", {})
        if not isinstance(cfg, dict):
            return None
        env_action = (os.environ.get("RAYSCAN_REDIS_EXPLOIT_ACTION") or "").strip().lower()
        cfg_action = str(cfg.get("action") or "").strip().lower()
        action = env_action or cfg_action
        if not action or action in ("none", "off", "disabled", "false"):
            return None
        if action in ("info", "probe", "check"):
            action = "read"
        enabled = bool(cfg.get("enabled", False))
        if not (enabled or env_action):
            return None
        if action != "read" and action not in WRITE_ACTIONS:
            self.logger.warning("[Redis] 未知利用动作 %r，已忽略（支持: read/%s）", action, "/".join(WRITE_ACTIONS))
            return None
        if action in WRITE_ACTIONS and os.environ.get("RAYSCAN_ENABLE_EXPLOIT") != "1":
            self.logger.warning(
                "[Redis] 利用动作 %s 需要环境变量 RAYSCAN_ENABLE_EXPLOIT=1，已跳过（仅允许只读验证）", action
            )
            return None
        return action, self._collect_exploit_params(cfg)

    # ── 扫描入口 ────────────────────────────────────────────────

    async def _scan_impl(self, target: ScanTarget) -> List[Vulnerability]:
        self._refresh_runtime_options()
        host, ports, use_tls = self._resolve_target(target)
        if not host or not ports:
            return []

        # host 级去重：同一扫描实例内每个 host 只探测一次（CrawlDetect 等重复调用直接跳过）
        dedup_key = f"{host.lower()}|tls={int(use_tls)}"
        if dedup_key in self._scanned_hosts:
            return []
        self._scanned_hosts.add(dedup_key)

        self._found_vulns = []
        verify_ssl = bool(self.config.get("verify_ssl", True))
        found: List[Vulnerability] = []
        for port in ports:
            try:
                vulns = await self._probe_port(host, port, use_tls, verify_ssl)
            except Exception as exc:  # noqa: BLE001 - 单端口探测失败不阻断其他端口
                self.logger.debug("[Redis] probe %s:%s failed: %s", host, port, exc)
                continue
            if vulns:
                found.extend(vulns)

        self._found_vulns.extend(found)
        return found

    async def _probe_port(self, host: str, port: int, use_tls: bool, verify_ssl: bool) -> List[Vulnerability]:
        connection = RedisConnection(
            host,
            port,
            connect_timeout=self._connect_timeout,
            command_timeout=self._command_timeout,
            use_tls=use_tls,
            verify_ssl=verify_ssl,
        )
        try:
            await connection.connect()
        except Exception as exc:  # noqa: BLE001 - 端口未开放/非 Redis 结束
            self.logger.debug("[Redis] connect %s:%s failed: %s", host, port, exc)
            return []

        try:
            unauthenticated = False
            weak_password: Optional[str] = None
            weak_index = 0

            ping_reply = await connection.execute("PING")
            if isinstance(ping_reply, RedisErrorReply):
                if _is_noauth_error(ping_reply):
                    check_weak = bool(self.config.get("modules.redis.check_weak_passwords", True))
                    if not check_weak:
                        self.logger.debug("[Redis] %s:%s requires authentication; skip", host, port)
                        return []
                    weak_password, weak_index = await self._try_weak_passwords(connection)
                    if weak_password is None:
                        self.logger.debug(
                            "[Redis] %s:%s requires authentication; weak-password list miss", host, port
                        )
                        return []
                else:
                    # 非 NOAUTH 错误：可能是 PING 被重命名/禁用，进一步用 INFO 确认身份
                    info_probe = await connection.execute("INFO")
                    if not _is_redis_info(info_probe):
                        self.logger.debug(
                            "[Redis] %s:%s is not Redis (PING error: %s)", host, port, ping_reply.message
                        )
                        return []
                    unauthenticated = True
            elif ping_reply == "PONG":
                unauthenticated = True
            else:
                info_probe = await connection.execute("INFO")
                if not _is_redis_info(info_probe):
                    return []
                unauthenticated = True

            info_reply = await connection.execute("INFO")
            if not _is_redis_info(info_reply):
                if isinstance(info_reply, RedisErrorReply):
                    self.logger.debug(
                        "[Redis] %s:%s INFO refused after PING: %s", host, port, info_reply.message
                    )
                return []
            info = parse_info(info_reply)

            readonly = await self._collect_readonly(connection)
            version = str(info.get("redis_version", "unknown"))
            base_context: Dict[str, Any] = {
                "service": "redis",
                "host": host,
                "port": port,
                "tls": use_tls,
                "redis_version": version,
                "os": info.get("os", ""),
                "arch_bits": info.get("arch_bits", ""),
                "process_id": info.get("process_id", ""),
                "role": info.get("role", ""),
                "auth_required": not unauthenticated,
                "weak_password": weak_password,
                "config_allowed": readonly["config_allowed"],
                "config_dir": readonly["config_dir"],
                "config_dbfilename": readonly["config_dbfilename"],
                "dbsize": readonly["dbsize"],
                "sample_keys": readonly["sample_keys"],
                "permission_required": True,
            }

            evidence_parts = []
            if unauthenticated:
                evidence_parts.append("PING -> PONG（无需认证）")
            else:
                evidence_parts.append(f"AUTH 成功（弱口令字典第 {weak_index} 条命中）")
            evidence_parts.append(f"redis_version={version}")
            for key in ("os", "arch_bits", "process_id"):
                if info.get(key):
                    evidence_parts.append(f"{key}={info[key]}")
            if readonly["config_dir"]:
                evidence_parts.append(f"CONFIG GET dir={readonly['config_dir']}")
            if readonly["config_dbfilename"]:
                evidence_parts.append(f"CONFIG GET dbfilename={readonly['config_dbfilename']}")
            if readonly["dbsize"] is not None:
                evidence_parts.append(f"DBSIZE={readonly['dbsize']}")
            if readonly["sample_keys"]:
                evidence_parts.append(f"SCAN 样本 keys={readonly['sample_keys'][:5]}")
            evidence = "; ".join(evidence_parts)
            target_url = _redis_url(host, port, use_tls)

            if unauthenticated:
                # CONFIG 可用意味着默认配置下可写文件（未启用 ACL/rename-command）
                severity = (
                    Severity.CRITICAL if (readonly["config_allowed"] and readonly["config_dir"]) else Severity.HIGH
                )
                primary = self._create_vuln(
                    url=target_url,
                    param=None,
                    param_type=None,
                    method="REDIS",
                    payload="PING; INFO; CONFIG GET dir; CONFIG GET dbfilename; DBSIZE; SCAN 0 COUNT n",
                    vuln_type="unauthorized_access",
                    severity=severity,
                    confidence=Confidence.CERTAIN,
                    evidence=evidence,
                    description=(
                        f"Redis 服务 {host}:{port} 未启用认证（或未限制来源访问），未认证客户端可直接执行 INFO / "
                        f"CONFIG GET / SCAN 等管理命令（版本 {version}）。攻击者可进一步读取数据、写入 "
                        f"SSH 公钥 / crontab / WebShell 或通过主从复制实现远程代码执行。"
                    ),
                    recommendation=(
                        "启用 requirepass 或 Redis 6 ACL 强密码认证；bind 仅监听 127.0.0.1 或内网管理地址，"
                        "并通过防火墙/安全组限制来源；使用 rename-command 或 ACL 禁用 CONFIG/EVAL/FLUSHALL 等高危命令；"
                        "以低权限专用用户运行 Redis，禁止使用 root 启动。"
                    ),
                    context=base_context,
                    explicit_vuln_type=VulnerabilityType.UNAUTHORIZED_ACCESS,
                )
                primary.title = f"Redis 未授权访问 ({host}:{port})"
                primary.cwe_id = 306
                primary.references = [
                    "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
                    "https://cwe.mitre.org/data/definitions/306.html",
                ]
            else:
                primary = self._create_vuln(
                    url=target_url,
                    param=None,
                    param_type=None,
                    method="REDIS",
                    payload=f"AUTH <password #{weak_index}>",
                    vuln_type="weak_credentials",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CERTAIN,
                    evidence=evidence,
                    description=(
                        f"Redis 服务 {host}:{port} 启用了认证但存在弱口令（AUTH 使用字典中第 {weak_index} 条口令"
                        f"即认证成功，版本 {version}）。攻击者可借此获得 Redis 完整控制权限。"
                    ),
                    recommendation=(
                        "立即更换为高强度随机密码（requirepass 或 ACL 用户密码）；限制来源 IP；"
                        "禁用或重命名 CONFIG/EVAL 等危险命令，避免认证后仍可直接写文件。"
                    ),
                    context=base_context,
                    explicit_vuln_type=VulnerabilityType.WEAK_CREDENTIALS,
                )
                primary.title = f"Redis 弱口令 ({host}:{port})"
                primary.cwe_id = 521
                primary.references = [
                    "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
                    "https://cwe.mitre.org/data/definitions/521.html",
                ]

            vulns: List[Vulnerability] = [primary]
            plan = self._resolve_exploit_plan()
            if plan is not None:
                action, params = plan
                exploiter = RedisExploiter(
                    host,
                    port,
                    timeout=self._command_timeout,
                    use_tls=use_tls,
                    verify_ssl=verify_ssl,
                    password=weak_password,
                )
                outcome = await exploiter.execute(action, params)
                if outcome.success:
                    if action == "read":
                        primary.context["exploit_read"] = outcome.details
                        primary.evidence = f"{primary.evidence or ''}; 利用验证: {outcome.summary}"
                    else:
                        primary.context["exploit_action"] = action
                        primary.context["exploit_success"] = True
                        primary.context["exploit_details"] = outcome.details
                        vulns.append(self._build_exploit_vuln(host, port, action, outcome, primary.context))
                else:
                    self.logger.warning(
                        "[Redis] exploit action=%s on %s:%s failed: %s", action, host, port, outcome.summary
                    )
                    primary.context["exploit_attempt"] = {
                        "action": action,
                        "success": False,
                        "summary": outcome.summary[:300],
                    }
            return vulns
        finally:
            await connection.close()

    async def _collect_readonly(self, connection: RedisConnection) -> Dict[str, Any]:
        """未授权/认证成功后做最小化只读采集（不修改任何服务端状态）。"""
        config_dir = ""
        config_dbfilename = ""
        config_allowed = False
        for name in ("dir", "dbfilename"):
            try:
                reply = await connection.execute("CONFIG", "GET", name)
            except Exception:  # noqa: BLE001 - CONFIG 被禁用时继续
                reply = None
            if isinstance(reply, list) and len(reply) >= 2 and reply[1] is not None:
                if name == "dir":
                    config_dir = str(reply[1])
                else:
                    config_dbfilename = str(reply[1])
                config_allowed = True

        dbsize: Optional[int] = None
        try:
            dbsize_reply = await connection.execute("DBSIZE")
            if isinstance(dbsize_reply, int):
                dbsize = dbsize_reply
        except Exception:  # noqa: BLE001 - DBSIZE 失败忽略
            pass

        keys: List[str] = []
        if self._max_keys_sample > 0:
            try:
                scan_reply = await connection.execute("SCAN", "0", "COUNT", str(self._max_keys_sample))
            except Exception:  # noqa: BLE001 - SCAN 被禁用/旧版本时忽略
                scan_reply = None
            if isinstance(scan_reply, list) and len(scan_reply) == 2 and isinstance(scan_reply[1], list):
                for item in scan_reply[1]:
                    if item is None:
                        continue
                    keys.append(str(item)[:120])
                    if len(keys) >= self._max_keys_sample:
                        break

        return {
            "config_allowed": config_allowed,
            "config_dir": config_dir,
            "config_dbfilename": config_dbfilename,
            "dbsize": dbsize,
            "sample_keys": keys,
        }

    async def _try_weak_passwords(self, connection: RedisConnection) -> Tuple[Optional[str], int]:
        """在 NOAUTH 实例上做有限次 AUTH 尝试；返回 (命中口令, 字典序号)。"""
        raw = self.config.get("modules.redis.weak_passwords", [])
        if not isinstance(raw, (list, tuple)):
            raw = []
        candidates: List[str] = []
        for item in raw:
            pwd = str(item)
            if not pwd or pwd in candidates:
                continue
            candidates.append(pwd)

        max_attempts = self._cfg_int("modules.redis.max_password_attempts", 7, 1, 20)
        for idx, pwd in enumerate(candidates[:max_attempts], start=1):
            reply = await connection.execute("AUTH", pwd)
            if reply == "OK":
                return pwd, idx
            if isinstance(reply, RedisErrorReply):
                continue
        return None, 0

    def _build_exploit_vuln(
        self,
        host: str,
        port: int,
        action: str,
        outcome: RedisExploitOutcome,
        base_context: Dict[str, Any],
    ) -> Vulnerability:
        details = outcome.details or {}
        extra = ""
        if details.get("target_path"):
            extra = f"；写入路径 {details['target_path']}"
        severity = Severity.HIGH if action == "replica" else Severity.CRITICAL
        context = dict(base_context)
        context.update(
            {
                "exploit_action": action,
                "exploit_success": True,
                "exploit_details": details,
            }
        )
        vuln = self._create_vuln(
            url=_redis_url(host, port, bool(base_context.get("tls"))),
            param=None,
            param_type=None,
            method="REDIS",
            payload=f"redis_exploiter:{action}",
            vuln_type=f"exploit_{action}",
            severity=severity,
            confidence=Confidence.CERTAIN,
            evidence=f"{outcome.summary}{extra}",
            description=(
                f"Redis 未授权/弱口令已升级为实际利用（action={action}），目标 {host}:{port}。"
                f"{outcome.summary}"
            ),
            recommendation=(
                "立即隔离受影响主机并按应急流程处置：删除写入的文件/SSH 公钥/crontab 条目、"
                "恢复 Redis CONFIG dir/dbfilename、更换认证凭据与所有可能暴露的密钥，"
                "并排查是否存在后续持久化或横向移动。"
            ),
            context=context,
            explicit_vuln_type=VulnerabilityType.REMOTE_CODE_EXECUTION,
        )
        if action == "replica":
            vuln.title = f"Redis 主从复制被指向外部主机 ({host}:{port})"
            vuln.cwe_id = 306
        elif action == "ssh_key":
            vuln.title = f"Redis 未授权写入 SSH 公钥 ({host}:{port})"
            vuln.cwe_id = 306
        elif action == "cron":
            vuln.title = f"Redis 未授权写入 Crontab ({host}:{port})"
            vuln.cwe_id = 306
        else:
            vuln.title = f"Redis 未授权写入文件/WebShell ({host}:{port})"
            vuln.cwe_id = 306
        vuln.references = [
            "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
            "https://cwe.mitre.org/data/definitions/306.html",
        ]
        return vuln

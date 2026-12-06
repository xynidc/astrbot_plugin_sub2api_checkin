"""AstrBot 插件：Sub2API 群签到加余额（管理员密钥 + 绑定码模式）。

工作方式：

1. 管理员在插件配置中填写 Sub2API 站点地址、「管理员 API 密钥」以及
   绑定页地址（配套的 PHP 绑定码页面）；
2. 用户在绑定页输入站点账户，获得一次性密钥；
3. 群里发送 /api link 密钥 记录绑定；若 QQ 号未绑定，先发 /api bind
   生成 BIND- 密钥，在群里 @机器人 后发送该密钥完成 QQ 号绑定（10 分钟内有效）；
4. 每天群友发送 /api checkin 并回答人机验证，机器人调用站点管理端接口，
   给该用户账户「随机金额加余额」，每 24 小时一次；

使用的 Sub2API（https://github.com/Wei-Shaw/sub2api）管理端接口：

    GET  /api/v1/admin/users?search=<邮箱>   按邮箱查找用户
    GET  /api/v1/admin/users/:id             查询用户（余额）
    POST /api/v1/admin/users/:id/balance     调整余额

认证方式（管理员密钥，静态长期有效）：

    x-api-key: <管理员在 系统设置 -> 管理员 API 密钥 中生成的密钥>

调整余额请求体（balance 必须大于 0）：

    {"balance": 0.35, "operation": "add", "notes": "AstrBot 群签到奖励"}

绑定码验码接口（配套 PHP 绑定页提供）：

    GET {bind_api_url}?api=verify&code=<码>&sign=HMAC_SHA256(密钥, "verify:"+码)

所有站点接口返回统一信封 {"code": 0, "message": "...", "data": {...}}，
code == 0 表示成功；分页数据 data.items / data.total。

Copyright (C) 2026 xynidc <https://github.com/xynidc>

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU Affero General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option) any
later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE.  See the GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License along
with this program.  If not, see <https://www.gnu.org/licenses/>.
"""

import asyncio
import hashlib
import hmac as hmac_mod
import json
import os
import random
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

from astrbot.api import AstrBotConfig, logger
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.star import Context, Star, StarTools, register

try:  # 按钮组件属于较新版本特性，旧版本自动降级为纯文本
    from astrbot.api.message_components import ActionRow, At, Button, Plain
except ImportError:  # pragma: no cover
    ActionRow = At = Button = Plain = None

try:
    import aiohttp
except ImportError:  # pragma: no cover - aiohttp 是 AstrBot 核心依赖
    aiohttp = None

PLUGIN_NAME = "astrbot_plugin_sub2api_checkin"
LOG_PREFIX = "[sub2api_checkin]"

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

HELP_TEXT = (
    "Sub2API 指令\n"
    "• /'指令前缀' info：查询当前 QQ 的账号信息\n"
    "• /'指令前缀' checkin：每日签到\n"
    "• /'指令前缀' link <密钥>：绑定网站账户\n"
    "• /'指令前缀' bind：绑定 QQ 号\n"
    "• /'指令前缀' help：获取帮助\n"
    "指令也可以用 # 开头，如 #'指令前缀' info。"
)

# 模板目录（与 main.py 同级的 md文案 文件夹，留空则使用内置默认文案）
TPL_DIR = Path(__file__).parent / "md文案"

# 绑定密钥 / 挂起 / 人机验证 有效期（秒）
BIND_KEY_TTL = 600
PENDING_LINK_TTL = 600
CAPTCHA_TTL = 120

BIND_PREFIX = "BIND-"
BIND_KEY_RE = re.compile(r"BIND-[2-9A-HJ-NP-Z]{4,12}", re.IGNORECASE)

DEFAULT_TPLS = {
    "help/帮助菜单": HELP_TEXT,
    "checkin/未绑定 QQ": "尚未绑定 QQ 号，请先发送 /'指令前缀' bind 完成 QQ 号绑定。",
    "checkin/未绑定平台": (
        "已绑定 QQ 号，但尚未绑定平台账号。\n"
        "请到绑定页生成密钥后发送 /'指令前缀' link 密钥。"),
    "checkin/签到成功": (
        "签到成功！获得 '金额'\n"
        "当前余额：'余额'\n"
        "累计获得：'累计'"),
    "checkin/签到未满24h": (
        "签到失败：距离上次签到未满 24 小时，"
        "请于 '小时' 小时 '分钟' 分钟 后再来"),
    "checkin/签到验证错误": "人机验证失败，请重新发送 /'指令前缀' checkin",
    "checkin/人机验证": (
        "人机验证：'a' + 'b' = ?\n"
        "请在 2 分钟内直接发送答案（无需指令前缀）"),
    "info/未绑定 QQ文案": "尚未绑定 QQ 号，请先发送 /'指令前缀' bind 完成 QQ 号绑定。",
    "info/未绑定平台账号文案": (
        "已绑定 QQ 号，但尚未绑定平台账号。\n"
        "请到绑定页生成密钥后发送 /'指令前缀' link 密钥。"),
    "info/查询账号信息成功": (
        "用户名：'平台用户名'\n"
        "账号：'账号'\n"
        "当前余额：'平台余额'\n"
        "并发数上限：'平台并发数'\n"
        "冻结金额：'冻结'\n"
        "今日签到：'今日签到'\n"
        "上次签到：'上次签到'（获得 '上次奖励'）\n"
        "累计获得：'累计'"),
    "bind/发起绑定": (
        "请复制下面的密钥，并在 10 分钟内于群内 @机器人 后发送：\n"
        "'密钥'"),
    "bind/QQ用户等级过低": (
        "绑定失败：你的 QQ 等级为 '我的等级'，需大于 '最低等级' 级"),
    "bind/未查询到密钥": "密钥无效或已过期，请重新发送 /'指令前缀' bind 获取新的绑定密钥",
    "bind/绑定成功": "QQ 号绑定成功，请继续发送 /'指令前缀' link 密钥绑定平台账号",
    "bind/已绑定": (
        "你的 QQ 号已绑定，无需重复绑定。\n"
        "请发送 /'指令前缀' link 密钥绑定平台账号。"),
    "bind/绑定失败": "绑定失败：'原因'",
    "link/不存在的绑定密钥文案": "绑定失败：'原因'",
    "link/未绑定 QQ文案": (
        "密钥已记录，请在 10 分钟内完成 QQ 号绑定：\n"
        "1. 发送 /'指令前缀' bind 获取 BIND- 密钥\n"
        "2. 群内 @机器人 后发送该密钥"),
    "link/绑定成功文案": (
        "绑定成功！\n"
        "账户：'账号'\n"
        "现在可以发送 /'指令前缀' checkin 领取随机额度了"),
    "link/超时文案": (
        "绑定超时：密钥已超过 10 分钟有效期，请重新发送 /'指令前缀' link 密钥"),
    "link/换绑成功提示": "原 QQ 号已自动解除绑定。",
}

# md 模板末尾备注里要求的按钮：模板名 → (按钮文字, 回调动作 ID, 样式)
# 仅 QQ 官方机器人渠道能显示按钮；OneBot（SnowLuma）会自动降级为纯文本
TPL_BUTTONS = {
    "bind/未查询到密钥": ("重新绑定", "sub2bind_new", "default"),
    "checkin/未绑定 QQ": ("绑定QQ号", "sub2bind_new", "default"),
    "info/未绑定 QQ文案": ("绑定QQ号", "sub2bind_new", "default"),
    "link/未绑定 QQ文案": ("绑定QQ号", "sub2bind_new", "default"),
    "info/查询账号信息成功": ("立即签到", "sub2checkin", "default"),
}


class AdminAPIError(Exception):
    """Sub2API 管理端接口错误。"""

    def __init__(self, message: str, status: Optional[int] = None,
                 code: Optional[str] = None):
        super().__init__(message)
        self.status = status
        self.code = code


CODE_RE = re.compile(r"^[2-9A-HJ-NP-Z]{8}$")  # 与绑定页字符集一致

# 文案模板语法：'变量' 替换为实际值（如 '用户名'）；行首 ` 且未闭合的行视为备注
VAR_RE = re.compile(r"'([^'\n]{1,32})'")


class BindCodeClient:
    """绑定码验码客户端（配套 PHP 绑定页的 verify / consume API）。

    verify  只查询不核销（供前置校验）；consume 核销绑定码（一次性语义生效点）。
    """

    def __init__(self, session: "aiohttp.ClientSession", base_url: str,
                 secret: str, timeout: int = 15, proxy: str = ""):
        self._session = session
        self._base = (base_url or "").strip().rstrip("/")
        self._secret = (secret or "").strip()
        self._timeout = aiohttp.ClientTimeout(total=max(5, int(timeout or 15)))
        self._proxy = (proxy or "").strip() or None

    async def _call(self, action: str, code: str) -> dict:
        if not self._base or not self._secret:
            raise AdminAPIError("管理员尚未配置绑定页地址(bind_api_url)与验码密钥"
                                "(bind_api_secret)")
        sign = hmac_mod.new(self._secret.encode(), f"{action}:{code}".encode(),
                            hashlib.sha256).hexdigest()
        url = f"{self._base}?api={action}&code={code}&sign={sign}"
        headers = {"Accept": "application/json", "User-Agent": DEFAULT_UA}
        kwargs: dict = {"headers": headers, "timeout": self._timeout}
        if self._proxy:
            kwargs["proxy"] = self._proxy
        try:
            async with self._session.get(url, **kwargs) as resp:
                status = resp.status
                text = await resp.text()
        except asyncio.TimeoutError:
            raise AdminAPIError("绑定页请求超时") from None
        except aiohttp.ClientError as e:
            raise AdminAPIError(f"无法连接绑定页（{e.__class__.__name__}）") from None
        try:
            data = json.loads(text)
        except ValueError:
            raise AdminAPIError(f"绑定页返回了非 JSON 响应（HTTP {status}）") from None
        if not isinstance(data, dict):
            raise AdminAPIError("绑定页响应格式异常")
        if not data.get("ok"):
            raise AdminAPIError(str(data.get("error") or "绑定码无效"))
        return data

    async def verify(self, code: str) -> dict:
        """查询绑定码（不核销），返回 {'email': ..., 'qq': ..., 'mode': ...}。"""
        data = await self._call("verify", code)
        mode = str(data.get("mode") or "bind").lower()
        return {"email": str(data.get("email") or ""),
                "qq": str(data.get("qq") or ""),
                "mode": "rebind" if mode == "rebind" else "bind"}

    async def consume(self, code: str) -> None:
        """核销绑定码（一次性）。"""
        await self._call("consume", code)

    async def blacklist(self) -> dict:
        """获取绑定黑名单，返回 {小写邮箱: 原因}。"""
        data = await self._call("blacklist", "")
        items = data.get("items")
        out: dict = {}
        if isinstance(items, list):
            for it in items:
                if isinstance(it, dict) and it.get("email"):
                    out[str(it["email"]).strip().lower()] = \
                        str(it.get("reason") or "")
        return out


class Sub2APIAdminClient:
    """Sub2API 管理端 API 客户端（x-api-key 认证）。"""

    def __init__(self, session: "aiohttp.ClientSession", base_url: str,
                 admin_key: str, timeout: int = 20, proxy: str = ""):
        self._session = session
        base = (base_url or "").strip().rstrip("/")
        if base.endswith("/api/v1"):
            self.api_base = base
        else:
            self.api_base = base + "/api/v1"
        self._admin_key = (admin_key or "").strip()
        self._timeout = aiohttp.ClientTimeout(total=max(5, int(timeout or 20)))
        self._proxy = (proxy or "").strip() or None

    async def _request(self, method: str, path: str, *,
                       json_body: Optional[dict] = None,
                       query: Optional[dict] = None) -> Any:
        """发起请求并解开统一信封，失败抛出 AdminAPIError。"""
        url = f"{self.api_base}/{path.lstrip('/')}"
        headers = {
            "Accept": "application/json",
            "User-Agent": DEFAULT_UA,
            "x-api-key": self._admin_key,
        }
        kwargs: dict = {
            "headers": headers,
            "params": query or None,
            "timeout": self._timeout,
        }
        if self._proxy:
            kwargs["proxy"] = self._proxy
        if json_body is not None:
            kwargs["json"] = json_body

        try:
            async with self._session.request(method, url, **kwargs) as resp:
                status = resp.status
                text = await resp.text()
        except asyncio.TimeoutError:
            raise AdminAPIError("请求站点超时") from None
        except aiohttp.ClientError as e:
            raise AdminAPIError(f"无法连接站点（{e.__class__.__name__}）") from None

        payload: Any = None
        if text:
            try:
                payload = json.loads(text)
            except ValueError:
                payload = None

        if 200 <= status < 300:
            if isinstance(payload, dict) and "code" in payload:
                code = payload.get("code")
                if code == 0:
                    return payload.get("data") if "data" in payload else payload
                message = str(payload.get("message") or payload.get("detail")
                              or "请求失败")
                if isinstance(code, int) and 400 <= code < 600:
                    status = code
                raise AdminAPIError(message, status=status,
                                    code=str(payload.get("reason") or ""))
            if payload is None:
                raise AdminAPIError(f"站点返回了非 JSON 响应（HTTP {status}）",
                                    status=status)
            return payload

        if isinstance(payload, dict) and ("message" in payload or "code" in payload):
            message = str(payload.get("message") or payload.get("detail")
                          or f"HTTP {status}")
            code_val = payload.get("code")
            if isinstance(code_val, int) and 400 <= code_val < 600:
                status = code_val
            raise AdminAPIError(message, status=status,
                                code=str(payload.get("reason") or ""))
        # 非 JSON 错误体（如 Gin 的 404 page not found）
        raise AdminAPIError(f"HTTP {status}", status=status)

    # -- 管理端接口 ---------------------------------------------------------

    async def find_user_by_email(self, email: str) -> Optional[dict]:
        """按邮箱查找用户；未找到返回 None。"""
        data = await self._request(
            "GET", "admin/users",
            query={"search": email, "page": 1, "page_size": 25})
        items = (data or {}).get("items") or []
        target = email.strip().lower()
        for item in items:
            if str(item.get("email", "")).strip().lower() == target:
                return item
        return None

    async def get_user(self, user_id: int) -> dict:
        data = await self._request("GET", f"admin/users/{user_id}")
        return data or {}

    async def add_balance(self, user_id: int, amount: float,
                          notes: str = "") -> dict:
        """给用户加余额（operation=add），返回更新后的用户数据。"""
        body: dict = {"balance": round(float(amount), 2),
                      "operation": "add"}
        if notes:
            body["notes"] = notes
        data = await self._request("POST", f"admin/users/{user_id}/balance",
                                   json_body=body)
        return data or {}


def fmt_amount(value: Any) -> str:
    """金额显示：整数不带小数，小数最多保留 2 位。"""
    if value is None:
        return "?"
    if isinstance(value, str):
        return value
    try:
        f = float(value)
    except (TypeError, ValueError):
        return str(value)
    if abs(f - round(f)) < 1e-9:
        return str(int(round(f)))
    return f"{f:.2f}".rstrip("0").rstrip(".")


def mask_email(email: str) -> str:
    if not email or "@" not in email:
        return email or "?"
    name, _, domain = email.partition("@")
    head = name[:2] if len(name) >= 2 else name
    return f"{head}***@{domain}"


class UserStore:
    """绑定用户持久化（data/plugin_data/<plugin>/users.json）。"""

    def __init__(self, path: str):
        self._path = path
        self._users: dict = {}
        self._lock = asyncio.Lock()
        self.load()

    def load(self) -> None:
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._users = data.get("users", {}) if isinstance(data, dict) else {}
        except FileNotFoundError:
            self._users = {}
        except Exception as e:  # noqa: BLE001 - 防御损坏文件
            logger.error("%s 读取用户数据失败：%s", LOG_PREFIX, e)
            self._users = {}

    def save(self) -> None:
        tmp = self._path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self._path), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"users": self._users}, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self._path)
        except Exception as e:  # noqa: BLE001
            logger.error("%s 写入用户数据失败：%s", LOG_PREFIX, e)

    def get(self, key: str) -> Optional[dict]:
        return self._users.get(key)

    async def set(self, key: str, value: dict) -> None:
        async with self._lock:
            self._users[key] = value
            self.save()

    async def remove(self, key: str) -> bool:
        async with self._lock:
            if key in self._users:
                del self._users[key]
                self.save()
                return True
            return False

    def all(self) -> dict:
        return dict(self._users)


@register(
    PLUGIN_NAME,
    "xynidc",
    "Sub2API 群签到随机加余额：绑定码绑定 QQ，管理员密钥加款",
    "4.0.7",  # 与 metadata.yaml 的 version 保持一致
    "https://github.com/xynidc/astrbot_plugin_sub2api_checkin",
)
class Sub2APICheckinPlugin(Star):
    def __init__(self, context: Context, config: Optional[AstrBotConfig] = None):
        # 不向 Star 基类传递 config，以兼容旧版 AstrBot 的构造签名
        super().__init__(context)
        self.config: dict = config or {}
        self._store: Optional[UserStore] = None
        self._session: Optional["aiohttp.ClientSession"] = None
        # 绑定黑名单缓存（签到前核查用，TTL 5 分钟，拉取失败沿用旧名单）
        self._bl_cache: dict = {}
        self._bl_at: float = 0.0
        # QQ 号绑定密钥：{密钥: {"owner": 用户key, "expires": ts}}
        self._bind_keys: dict = {}
        # 待绑定的平台账号（/api link 验码成功但 QQ 尚未绑定）
        self._pending_links: dict = {}
        # 人机验证状态：{用户key: {"answer": int, "expires": ts}}
        self._captcha: dict = {}

    # ==================== 生命周期 ====================

    async def initialize(self):
        if aiohttp is None:
            logger.error("%s 缺少 aiohttp 依赖，插件无法工作", LOG_PREFIX)
            return
        try:
            data_dir = StarTools.get_data_dir(PLUGIN_NAME)
        except Exception:  # noqa: BLE001 - 兼容未提供 StarTools 的旧版本
            data_dir = Path("data") / "plugin_data" / PLUGIN_NAME
            data_dir.mkdir(parents=True, exist_ok=True)
        self._store = UserStore(str(data_dir / "users.json"))
        self._session = aiohttp.ClientSession()
        logger.info("%s 插件已加载，当前绑定用户 %d 个",
                    LOG_PREFIX, len(self._store.all()))

    async def terminate(self):
        if self._session:
            await self._session.close()
            self._session = None
        logger.info("%s 插件已卸载", LOG_PREFIX)

    # ==================== 配置解析 ====================

    def _client(self) -> Sub2APIAdminClient:
        if self._session is None:
            raise AdminAPIError("插件未初始化完成（缺少 aiohttp），请检查日志")
        site = str(self.config.get("site_url") or "").strip()
        key = str(self.config.get("admin_key") or "").strip()
        if not site or not key:
            raise AdminAPIError(
                "管理员尚未完成配置：请在插件配置中填写站点地址(site_url)与管理员密钥(admin_key)")
        return Sub2APIAdminClient(
            self._session, site, key,
            timeout=int(self.config.get("request_timeout") or 20),
            proxy=str(self.config.get("proxy") or ""),
        )

    def _bind_client(self) -> BindCodeClient:
        if self._session is None:
            raise AdminAPIError("插件未初始化完成（缺少 aiohttp），请检查日志")
        return BindCodeClient(
            self._session,
            str(self.config.get("bind_api_url") or ""),
            str(self.config.get("bind_api_secret") or ""),
            timeout=int(self.config.get("request_timeout") or 20),
            proxy=str(self.config.get("proxy") or ""),
        )

    def _reward_range(self) -> tuple:
        try:
            lo = float(self.config.get("reward_min", 0.1))
        except (TypeError, ValueError):
            lo = 0.1
        try:
            hi = float(self.config.get("reward_max", 0.5))
        except (TypeError, ValueError):
            hi = 0.5
        if lo > hi:
            lo, hi = hi, lo
        lo = max(0.0, lo)
        hi = max(0.0, hi)
        return lo, hi

    def _roll_reward(self) -> float:
        lo, hi = self._reward_range()
        if hi <= 0:
            return 0.0
        amount = round(random.uniform(lo, hi), 2)
        if amount <= 0:
            amount = 0.01
        return amount

    def _reward_notes(self) -> str:
        return str(self.config.get("reward_notes") or "AstrBot 群签到奖励")

    def _checkin_groups(self) -> list:
        raw = self.config.get("checkin_groups") or []
        if isinstance(raw, str):
            raw = [raw]
        return [str(x).strip() for x in raw if str(x).strip()]

    @property
    def _platform_mode(self) -> str:
        """机器人接入方式：auto / snowluma / qq_official。"""
        mode = str(self.config.get("platform_mode") or "auto").strip().lower()
        return mode if mode in ("auto", "snowluma", "qq_official") else "auto"

    @property
    def _site_name(self) -> str:
        """文案里显示的站点名称（插件配置「中转站名称」）。"""
        return str(self.config.get("site_name") or "").strip() or "Sub2API"

    @property
    def _cmd_prefix(self) -> str:
        """指令开头的词（插件配置「指令前缀」，默认 api）。"""
        prefix = str(self.config.get("command_prefix") or "").strip()
        prefix = prefix.lstrip("/#").strip()
        return prefix or "api"

    def _reply_platforms(self) -> list:
        raw = self.config.get("reply_platforms") or []
        if isinstance(raw, str):
            raw = [raw]
        return [str(x).strip().lower() for x in raw if str(x).strip()]

    def _reply_allowed(self, event: AstrMessageEvent) -> bool:
        """配置了回复渠道白名单时，白名单之外的渠道一律静默（不回复任何信息）。"""
        allowed = self._reply_platforms()
        if not allowed:
            return True
        names = {(event.get_platform_name() or "").strip().lower()}
        umo = (getattr(event, "unified_msg_origin", "") or "").strip().lower()
        if ":" in umo:
            names.add(umo.split(":", 1)[0])
        return any(n in names for n in allowed)

    # ==================== 会话与绑定 ====================

    def _raw_key(self, event: AstrMessageEvent) -> str:
        return f"{event.get_platform_name()}:{event.get_sender_id()}"

    def _user_key(self, event: AstrMessageEvent) -> str:
        """跨渠道身份归一：官方 openid 已关联时，复用 SnowLuma 的 QQ 记录。"""
        raw = self._raw_key(event)
        alias = self._store.get("alias:" + raw)
        canonical = alias.get("canonical") if isinstance(alias, dict) else None
        return str(canonical) if canonical else raw

    def _sender_qq(self, event: AstrMessageEvent) -> str:
        """发送者 QQ 号；官方机器人（openid）返回空串。"""
        sid = str(event.get_sender_id() or "")
        if self._platform_mode == "qq_official":
            return ""
        # SnowLuma（OneBot）与自动模式：纯数字即视为 QQ 号
        return sid if sid.isdigit() else ""

    @staticmethod
    def _is_bare_bind_key(event: AstrMessageEvent, bind_key: str) -> bool:
        """消息正文除该绑定码外不应有其他内容。

        官方机器人发出的绑定说明消息本身就包含 BIND- 密钥，SnowLuma 会把它
        当成普通群消息收到；若不排除，会把机器人账号误绑成用户 QQ。
        """
        text = event.message_str or ""
        text = re.sub(r"<qqbot-at-user[^>]*/>", " ", text)  # 官方 MD @ 标签
        text = re.sub(r"\[CQ:at,[^\]]*\]", " ", text)      # OneBot CQ 码兜底
        text = re.sub(r"@[^\s@]*?\(\d+\)", " ", text)      # @昵称(QQ)
        text = re.sub(r"@\S+", " ", text)                  # @昵称
        text = re.sub(r"\s+", "", text)
        return text.upper() == bind_key.upper()

    async def _member_qq_level(self, event: AstrMessageEvent,
                               qq: str) -> Optional[int]:
        """查询群成员的 QQ 等级；拿不到返回 None。"""
        if self._platform_mode == "qq_official":
            return None
        gid = str(event.get_group_id() or "")
        if not (gid.isdigit() and qq.isdigit()):
            return None
        api = getattr(getattr(event, "bot", None), "api", None)
        call = getattr(api, "call_action", None)
        if call is None:
            return None
        try:
            info = await call("get_group_member_info", group_id=int(gid),
                              user_id=int(qq), no_cache=True)
        except Exception as e:  # noqa: BLE001 - 适配器不支持时跳过等级校验
            logger.warning("%s 查询群成员等级失败：%s", LOG_PREFIX, e)
            return None
        if not isinstance(info, dict):
            return None
        for field in ("qq_level", "level", "member_level"):
            val = info.get(field)
            if isinstance(val, int) and val > 0:
                return val
        return None

    def _tpl(self, name: str, **kw: Any) -> str:
        """读取 md文案/<name>.md（为空时用内置默认文案）并渲染。

        语法：`备注`（成对反引号）视为备注，不发送；行首未闭合的 ` 同样丢弃；
        '变量' 替换为对应值；仅由变量组成的行替换后为空则整行丢弃。
        """
        kw.setdefault("中转站名称", self._site_name)
        kw.setdefault("指令前缀", self._cmd_prefix)
        text = ""
        try:
            raw = (TPL_DIR / f"{name}.md").read_text(encoding="utf-8").strip()
            if raw:
                text = raw
        except Exception:  # noqa: BLE001 - 文件缺失或不可读时用默认
            pass
        if not text:
            text = DEFAULT_TPLS.get(name, "")
        return self._render(text, kw)

    @staticmethod
    def _render(text: str, kw: dict) -> str:
        out = []
        for line in text.split("\n"):
            s = line.strip()
            if s.startswith("```"):  # markdown 围栏（```text）保持原样
                out.append(line)
                continue
            if s.startswith("`") and not s.endswith("`"):
                continue  # 行首 ` 且未闭合 → 备注，整行丢弃
            if s.startswith("**") and not s.endswith("**"):
                continue  # 行首 ** 且未闭合 → 用户备注（按钮说明等），不发送
            if "'" in line:
                new = VAR_RE.sub(lambda m: str(kw.get(m.group(1), "")), line)
                if not new.strip() and line.strip():
                    continue  # 整行只有变量且没有值 → 丢弃
                line = new
            out.append(line)
        return "\n".join(out).strip()

    def _is_official(self, event: AstrMessageEvent) -> bool:
        """是否为 QQ 官方机器人渠道（只有它支持 MD 按钮）。"""
        mode = self._platform_mode
        if mode == "qq_official":
            return True
        if mode == "snowluma":
            return False
        name = (event.get_platform_name() or "").lower()
        umo = (getattr(event, "unified_msg_origin", "") or "").lower()
        return "qq_official" in name or umo.startswith("qq_official")

    @staticmethod
    def _at_text(text: str) -> str:
        """去掉 @用户 占位符，并让正文另起一行（@ 后固定换行）。"""
        rest = text.replace("@用户", "").lstrip(" \t")
        if rest and not rest.startswith("\n"):
            rest = "\n" + rest
        return rest

    def _plain(self, event: AstrMessageEvent, text: str):
        """包装 plain_result：模板中的 @用户 替换为真正 @ 发送者。"""
        if "@用户" in text:
            sid = str(event.get_sender_id() or "")
            if sid and not self._is_official(event):
                # OneBot（SnowLuma）用 CQ 码
                return event.plain_result(f"[CQ:at,qq={sid}]" + self._at_text(text))
            if sid and self._is_official(event) and At is not None:
                # 官方机器人用 At 组件（openid）
                return event.chain_result([At(qq=sid), Plain(self._at_text(text))])
        return event.plain_result(text)

    def _reply(self, event: AstrMessageEvent, name: str, *,
               show_button: bool = True, **kw: Any):
        """渲染模板，并按模板末尾备注附加按钮（仅 QQ 官方渠道）。"""
        text = self._tpl(name, **kw)
        # QQ 官方渠道：把绑定码做成「参数指令」标签，点击后自动填入输入框，
        # 由用户自己在群里发送（qqbot-cmd-input 为官方 Markdown 文本交互标签）
        if name == "bind/发起绑定" and kw.get("密钥") and self._is_official(event):
            code = quote(str(kw["密钥"]), safe="-")
            label = quote("填入绑定码")
            text += (f'\n<qqbot-cmd-input text="{code}" '
                     f'show="{label}" reference="false" />')
        spec = TPL_BUTTONS.get(name)
        if show_button and spec and self._is_official(event) and ActionRow is not None:
            label, action_id, style = spec
            try:
                row = ActionRow(buttons=[Button(
                    id=action_id, label=label,
                    action=Button.CallbackAction(),
                    style=Button.Style(style))])
                sid = str(event.get_sender_id() or "")
                parts = []
                if "@用户" in text:
                    text = self._at_text(text)
                    if sid and At is not None:
                        parts.append(At(qq=sid))
                parts.append(Plain(text))
                parts.append(row)
                return event.chain_result(parts)
            except Exception as e:  # noqa: BLE001 - 按钮失败时退回纯文本
                logger.warning("%s 构建按钮失败，已降级为文本：%s", LOG_PREFIX, e)
        return self._plain(event, text)

    def _gc_state(self) -> None:
        """清理过期的绑定密钥、挂起绑定与人机验证状态。"""
        now = time.time()
        for k in [k for k, v in self._bind_keys.items()
                  if v.get("expires", 0) < now]:
            self._bind_keys.pop(k, None)
        for k in [k for k, v in self._captcha.items()
                  if v.get("expires", 0) < now]:
            self._captcha.pop(k, None)
        # 挂起绑定保留 1 小时再清理，便于提示「绑定超时」
        for k in [k for k, v in self._pending_links.items()
                  if v.get("expires", 0) < now - 3600]:
            self._pending_links.pop(k, None)

    async def _blacklist(self) -> dict:
        """获取绑定黑名单（带缓存）。返回 {小写邮箱: 原因}。"""
        now = time.time()
        if now - self._bl_at < 300:
            return self._bl_cache
        try:
            self._bl_cache = await self._bind_client().blacklist()
            self._bl_at = now
        except AdminAPIError as e:
            # 拉取失败沿用旧缓存，不阻塞签到
            logger.warning("%s 获取绑定黑名单失败，沿用缓存：%s", LOG_PREFIX, e)
        return self._bl_cache

    def _revoke_reason(self, user: dict, blacklist: dict) -> Optional[str]:
        """邮箱命中黑名单时返回原因，否则 None。"""
        email = str(user.get("email") or "").strip().lower()
        if email and email in blacklist:
            return blacklist[email]
        return None

    def _revoke_text(self, reason: Optional[str]) -> str:
        base = "绑定已过期"
        if reason:
            base += f"：{reason}"
        return base + "\n请重新绑定后参与签到"

    def _checkin_allowed(self, event: AstrMessageEvent) -> bool:
        groups = self._checkin_groups()
        if not groups:
            return True
        umo = event.unified_msg_origin
        group_id = event.get_group_id() or ""
        for g in groups:
            if umo == g or (group_id and g.endswith(f":{group_id}")):
                return True
        return False

    # ==================== 指令：/<前缀> 统一入口 ====================

    @filter.regex(r"^\s*\S+(?:\s+.*)?$")
    async def api_cmd(self, event: AstrMessageEvent):
        """Sub2API 指令入口，指令前缀由插件配置「指令前缀」决定（默认 api）。"""
        if not getattr(event, "is_at_or_wake_command", False):
            return
        text = (event.message_str or "").strip()
        text = re.sub(r"<qqbot-at-user[^>]*/>", " ", text)
        text = re.sub(r"\[CQ:at,[^\]]*\]", " ", text).strip()
        m = re.match(r"^(\S+)(?:\s+(.*))?$", text, re.S)
        if not m or m.group(1).lower() != self._cmd_prefix.lower():
            return
        rest = (m.group(2) or "").strip()
        parts = rest.split(None, 1)
        sub = parts[0] if parts else ""
        arg = parts[1].strip() if len(parts) > 1 else ""
        async for result in self._api_dispatch(event, sub, arg):
            yield result

    async def _api_dispatch(self, event: AstrMessageEvent,
                            sub: str = "", arg: str = ""):
        """按子命令分发 info / checkin / link / bind / help。"""
        if not self._reply_allowed(event):
            return
        sub = (sub or "").strip().lower()
        self._gc_state()
        if sub in ("info", "信息"):
            async for result in self._info_flow(event):
                yield result
        elif sub in ("checkin", "签到"):
            async for result in self._checkin_flow(event, arg):
                yield result
        elif sub in ("link", "绑定"):
            async for result in self._link_flow(event, arg):
                yield result
        elif sub == "bind":
            async for result in self._bind_flow(event):
                yield result
        else:
            yield self._plain(event,self._tpl("help/帮助菜单"))

    async def _info_flow(self, event: AstrMessageEvent):
        """/api info：查询当前 QQ 的账号信息"""
        user = self._store.get(self._user_key(event))
        if not user or not user.get("qq"):
            yield self._reply(event, "info/未绑定 QQ文案")
            return
        if not user.get("user_id"):
            yield self._plain(event,self._tpl("info/未绑定平台账号文案"))
            return

        username = user.get("username") or "无"
        frozen = "0"
        conc = "无"
        try:
            profile = await self._client().get_user(user["user_id"])
            balance = fmt_amount(profile.get("balance"))
            frozen = fmt_amount(profile.get("frozen_balance") or 0)
            username = profile.get("username") or username
            for k in ("concurrency", "concurrency_limit", "concurrent",
                      "concurrent_limit", "max_concurrency"):
                if profile.get(k):
                    conc = str(profile[k])
                    break
        except AdminAPIError as e:
            balance = f"查询失败（{e}）"
        last_str = "无"
        last_reward = "0"
        if user.get("last_checkin_ts"):
            last_str = datetime.fromtimestamp(
                float(user["last_checkin_ts"])).strftime("%Y-%m-%d %H:%M")
            last_reward = fmt_amount(user.get("last_reward"))
        signed = bool(user.get("last_checkin_ts")) and \
            0 <= time.time() - float(user["last_checkin_ts"]) < 86400
        yield self._reply(event, "info/查询账号信息成功", show_button=not signed,
                          平台用户名=username, 平台并发数=conc, 平台余额=balance,
                          今日签到="已签到" if signed else
                          f"未签到，发送 /{self._cmd_prefix} checkin 签到",
                          账号=mask_email(user.get("email", "")), 冻结=frozen,
                          上次签到=last_str, 上次奖励=last_reward,
                          累计=fmt_amount(user.get("total_reward") or 0))

    async def _checkin_flow(self, event: AstrMessageEvent, arg: str = ""):
        """签到：绑定核查 → 黑名单 → 距上次满 24 小时 → 人机验证 → 随机加余额"""
        if not self._checkin_allowed(event):
            return
        key = self._user_key(event)
        user = self._store.get(key)
        if not user or not user.get("qq"):
            yield self._reply(event, "checkin/未绑定 QQ")
            return
        if not user.get("user_id"):
            yield self._plain(event,self._tpl("checkin/未绑定平台"))
            return

        # 签到前核查黑名单：命中则自动解绑
        reason = self._revoke_reason(user, await self._blacklist())
        if reason is not None:
            await self._store.remove(key)
            logger.info("%s 用户 %s 命中黑名单，已自动解绑（%s）",
                        LOG_PREFIX, user.get("email"), reason or "无原因")
            yield self._plain(event,self._revoke_text(reason))
            return

        if user.get("last_checkin_ts"):
            elapsed = time.time() - float(user["last_checkin_ts"])
            if 0 <= elapsed < 86400:
                remain_min = int(-(-(86400 - elapsed) // 60))  # 向上取整到分钟
                h, m = divmod(remain_min, 60)
                # 小时或分钟为 0 时只显示另一项
                remain_text = (f"{h} 小时 {m} 分钟" if h and m
                               else f"{h} 小时" if h else f"{m} 分钟")
                yield self._plain(event,self._tpl(
                    "checkin/签到未满24h", 剩余时间=remain_text,
                    小时=h, 分钟=m))
                return

        # 人机验证（算术题；答案可随命令发送，也可直接发送数字）
        answer = (arg or "").strip()
        if not answer:
            a, b = random.randint(1, 9), random.randint(1, 9)
            self._captcha[key] = {"answer": a + b,
                                  "expires": time.time() + CAPTCHA_TTL}
            yield self._plain(event,self._tpl("checkin/人机验证", a=a, b=b))
            return
        if not self._consume_captcha(key, answer):
            yield self._plain(event,self._tpl("checkin/签到验证错误"))
            return
        async for result in self._checkin_finish(event, key, user):
            yield result

    def _consume_captcha(self, key: str, answer: str) -> bool:
        """校验并消费人机验证状态。"""
        state = self._captcha.get(key)
        self._captcha.pop(key, None)
        return bool(
            state and state["expires"] >= time.time()
            and answer.isdigit() and int(answer) == state["answer"])

    async def _checkin_finish(self, event: AstrMessageEvent, key: str,
                              user: dict):
        """人机验证通过后：随机加余额并记录签到。"""
        today = datetime.now().strftime("%Y-%m-%d")
        amount = self._roll_reward()
        if amount <= 0:
            yield self._plain(event,"签到奖励额度配置为 0，请联系管理员检查插件配置")
            return
        try:
            data = await self._client().add_balance(
                user["user_id"], amount,
                notes=f"{self._reward_notes()} {today}")
        except AdminAPIError as e:
            text = self._checkin_error_text(e)
        else:
            new_balance = data.get("balance")
            if new_balance is None:
                try:
                    new_balance = (await self._client().get_user(
                        user["user_id"])).get("balance")
                except AdminAPIError:
                    new_balance = None
            user["last_checkin_ts"] = time.time()
            user["last_reward"] = amount
            user["total_reward"] = round(
                float(user.get("total_reward") or 0) + amount, 2)
            await self._store.set(key, user)
            text = self._tpl(
                "checkin/签到成功",
                金额=fmt_amount(amount),
                余额=fmt_amount(new_balance),
                累计=fmt_amount(user.get("total_reward")))
        yield self._plain(event,text)

    @filter.regex(r"^\s*\d{1,2}\s*$")
    async def captcha_answer_handler(self, event: AstrMessageEvent):
        """签到人机验证：直接发送答案数字（无需指令前缀）。

        仅在发送者存在挂起中的验证时生效，其余纯数字消息不响应。
        注意：群聊中需让 AstrBot 收到纯数字消息（唤醒前缀为空或私聊）。
        """
        if not self._reply_allowed(event):
            return
        key = self._user_key(event)
        if key not in self._captcha:
            return  # 没有挂起的验证时，纯数字消息一律忽略
        answer = (event.message_str or "").strip()
        if not self._consume_captcha(key, answer):
            yield self._plain(event,self._tpl("checkin/签到验证错误"))
            return
        user = self._store.get(key)
        if not user or not user.get("user_id"):
            return
        async for result in self._checkin_finish(event, key, user):
            yield result

    def _checkin_error_text(self, e: AdminAPIError) -> str:
        if e.status == 401 or e.code == "INVALID_ADMIN_KEY":
            return "管理员密钥无效或已更改，请联系管理员检查插件配置"
        if e.status == 404:
            return "站点账户不存在或已被删除，请联系管理员核对绑定页邮箱"
        return f"签到失败：{e}"

    # ==================== 绑定 / 解绑流程 ====================

    async def _link_flow(self, event: AstrMessageEvent, code: str):
        """/api link <密钥>：绑定平台账号；QQ 未绑定时先挂起 10 分钟"""
        key = self._user_key(event)
        code = (code or "").strip().upper()
        if not CODE_RE.match(code):
            yield self._plain(event,self._tpl(
                "link/不存在的绑定密钥文案",
                原因=f"用法：/{self._cmd_prefix} link 密钥"
                     "（8 位大写字母数字，请先在绑定页生成）"))
            return
        try:
            info = await self._bind_client().verify(code)
        except AdminAPIError as e:
            yield self._plain(event,
                self._tpl("link/不存在的绑定密钥文案", 原因=e))
            return

        mode = info.get("mode") or "bind"
        email = (info.get("email") or "").strip().lower()
        try:
            found = await self._client().find_user_by_email(email)
        except AdminAPIError as e:
            yield self._plain(event,
                self._tpl("link/不存在的绑定密钥文案", 原因=e))
            return
        if not found:
            yield self._plain(event,self._tpl(
                "link/不存在的绑定密钥文案",
                原因="站点上未找到该邮箱对应的用户"))
            return

        user = self._store.get(key) or {}
        if not user.get("qq"):
            # 记录挂起，等待用户完成 /api bind
            self._pending_links[key] = {
                "code": code,
                "email": found.get("email") or email,
                "user_id": found.get("id"),
                "username": found.get("username") or "",
                "mode": mode,
                "expires": time.time() + PENDING_LINK_TTL,
            }
            yield self._reply(event,
                "link/未绑定 QQ文案", 密钥=code)
            return

        try:
            await self._bind_client().consume(code)
        except AdminAPIError as e:
            yield self._plain(event,
                self._tpl("link/不存在的绑定密钥文案", 原因=e))
            return
        self._pending_links.pop(key, None)
        user["email"] = found.get("email") or email
        user["user_id"] = found.get("id")
        user["username"] = found.get("username") or ""
        user["bound_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        await self._store.set(key, user)
        revoked = 0
        if mode == "rebind":
            revoked = await self._revoke_other_qq(found.get("id"), key)
        text = self._tpl(
            "link/绑定成功文案",
            账号=mask_email(user["email"]),
            用户名=user["username"] or "无",
            QQ号=user.get("qq") or "")
        if revoked:
            text += "\n" + self._tpl("link/换绑成功提示")
        yield self._plain(event, text)

    async def _bind_flow(self, event: AstrMessageEvent):
        """/api bind：生成 QQ 号绑定密钥（BIND- 开头，10 分钟有效）"""
        key = self._user_key(event)
        user = self._store.get(key) or {}
        if user.get("qq"):
            applied = await self._apply_pending(key, user)
            if applied:
                yield self._plain(event,applied)
            else:
                yield self._plain(event,self._tpl("bind/已绑定"))
            return
        bind_key = self._new_bind_key(key)
        if self._is_official(event):
            # 记住发起绑定的官方身份，等 SnowLuma 校验完 QQ 等级后回填别名
            self._bind_keys[bind_key]["official_key"] = self._raw_key(event)
        yield self._reply(event, "bind/发起绑定", 密钥=bind_key, 有效期="10 分钟")

    def _new_bind_key(self, owner: str) -> str:
        for k in [k for k, v in self._bind_keys.items()
                  if v.get("expires", 0) < time.time()]:
            self._bind_keys.pop(k, None)
        alphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
        while True:
            tail = "".join(random.choice(alphabet) for _ in range(8))
            bind_key = BIND_PREFIX + tail
            if bind_key not in self._bind_keys:
                break
        self._bind_keys[bind_key] = {
            "owner": owner,
            "expires": time.time() + BIND_KEY_TTL,
        }
        return bind_key

    @filter.regex(r"(?i)BIND-[2-9A-HJ-NP-Z]{4,12}")
    async def bind_key_handler(self, event: AstrMessageEvent):
        """用户在群里 @机器人 后发送 BIND- 密钥，完成 QQ 号绑定。

        双渠道接入时，SnowLuma 负责查 QQ 号/等级，即使它不在回复白名单里也要
        静默完成绑定，随后由官方渠道回复。
        """
        allowed = self._reply_allowed(event)
        self._gc_state()
        m = BIND_KEY_RE.search(event.message_str or "")
        if not m:
            return
        code = m.group(0).upper()
        # 只接受“用户直接发码”的消息，忽略机器人自己发出的含密钥说明
        if not self._is_bare_bind_key(event, code):
            return
        async for result in self._bind_key_flow(event, code):
            if allowed:
                yield result

    async def _alias(self, raw: str, rec: dict) -> None:
        """把官方 openid 身份关联到 SnowLuma 的 QQ 记录。"""
        canonical = rec.get("canonical")
        if canonical and raw and raw != canonical:
            await self._store.set("alias:" + raw, {"canonical": canonical})

    async def _apply_pending_into(self, src: str, target: str,
                                  user: dict) -> Optional[str]:
        """把 src 身份上挂起的平台账号绑定迁移到 target 记录。"""
        pending = self._pending_links.get(src)
        if not pending:
            return None
        self._pending_links.pop(src, None)
        if pending["expires"] < time.time():
            return self._tpl("link/超时文案")
        try:
            await self._bind_client().consume(pending["code"])
        except AdminAPIError as e:
            return self._tpl("link/不存在的绑定密钥文案", 原因=e)
        user["email"] = pending["email"]
        user["user_id"] = pending["user_id"]
        user["username"] = pending["username"]
        user["bound_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        await self._store.set(target, user)
        text = self._tpl("link/绑定成功文案",
                         账号=mask_email(user["email"]),
                         用户名=user["username"] or "无",
                         QQ号=user.get("qq") or "")
        revoked = 0
        if pending.get("mode") == "rebind":
            revoked = await self._revoke_other_qq(pending.get("user_id"), target)
        if revoked:
            text += "\n" + self._tpl("link/换绑成功提示")
        return text

    async def _bind_key_flow(self, event: AstrMessageEvent, bind_key: str):
        """校验 BIND- 密钥并完成绑定（指令与按钮共用，支持双渠道协作）。"""
        raw = self._raw_key(event)
        rec = self._bind_keys.get(bind_key)
        if not rec or rec.get("expires", 0) < time.time():
            yield self._reply(event, "bind/未查询到密钥", 密钥=bind_key)
            return
        if rec.get("used"):
            # 已被 SnowLuma 核销：只有发起绑定的官方身份能拿到成功回执，其余视为过期
            if raw == rec.get("official_key") and rec.get("bound_qq"):
                await self._alias(raw, rec)
                yield self._reply(event, "bind/绑定成功",
                                  QQ=rec["bound_qq"], QQ号=rec["bound_qq"])
            else:
                yield self._reply(event, "bind/未查询到密钥", 密钥=bind_key)
            return
        claims = rec.setdefault("claims", [])
        if raw not in claims:
            claims.append(raw)
        if rec.get("official_key") and rec["official_key"] not in claims:
            claims.append(rec["official_key"])

        qq = self._sender_qq(event)
        if qq:
            # SnowLuma 渠道：查等级并真正写入 QQ 绑定
            min_level = int(self.config.get("min_qq_level") or 16)
            level = await self._member_qq_level(event, qq)
            if level is None:
                logger.warning("%s 未能获取 %s 的 QQ 等级，跳过等级校验",
                               LOG_PREFIX, qq)
            elif level < min_level:
                rec["fail_reason"] = f"QQ 等级需达到 {min_level} 级，当前为 {level} 级"
                yield self._plain(event,self._tpl(
                    "bind/QQ用户等级过低", 我的等级=level, 最低等级=min_level))
                return

            key = self._user_key(event)
            user = self._store.get(key) or {}
            user["qq"] = qq
            user["qq_bound_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            await self._store.set(key, user)
            # 标记已用，供同群的官方渠道读取（不立即删除，防止先到的官方事件扑空）
            rec["used"] = True
            rec["bound_qq"] = qq
            rec["canonical"] = key
            for other in claims:
                await self._alias(other, rec)
            applied = None
            for other in claims:
                if other and other != key:
                    applied = applied or await self._apply_pending_into(
                        other, key, user)
            applied = applied or await self._apply_pending(key, user)
            if applied:
                yield self._plain(event, applied)
            else:
                yield self._reply(event, "bind/绑定成功", QQ=qq, QQ号=qq)
            return

        # 官方渠道拿不到 QQ 号：等待同一进程里的 SnowLuma 完成校验
        rec.setdefault("official_key", raw)
        is_btn = False
        checker = getattr(event, "is_button_interaction", None)
        if callable(checker):
            try:
                is_btn = bool(checker())
            except Exception:  # noqa: BLE001
                is_btn = False
        if is_btn:
            yield self._plain(event,self._tpl(
                "bind/绑定失败",
                原因="请在群里直接发送上方绑定码，SnowLuma 会自动校验 QQ 等级后完成绑定"))
            return
        for _ in range(12):
            await asyncio.sleep(0.25)
            fresh = self._bind_keys.get(bind_key) or {}
            if fresh.get("used") and fresh.get("bound_qq"):
                await self._alias(raw, fresh)
                yield self._reply(event, "bind/绑定成功",
                                  QQ=fresh["bound_qq"], QQ号=fresh["bound_qq"])
                return
            if fresh.get("fail_reason"):
                yield self._plain(event,self._tpl(
                    "bind/绑定失败", 原因=fresh["fail_reason"]))
                return
        yield self._plain(event,self._tpl(
            "bind/绑定失败",
            原因="未检测到 SnowLuma 完成 QQ 校验，请确认 SnowLuma 机器人在同一群后重试"))

    # ==================== MD 按钮回调 ====================

    @filter.button_action("sub2bind_new")
    async def btn_bind_new(self, event: AstrMessageEvent):
        """按钮：生成 BIND- 绑定码。"""
        if not self._reply_allowed(event):
            return
        self._gc_state()
        async for result in self._bind_flow(event):
            yield result

    @filter.button_action("sub2bind_code")
    async def btn_bind_code(self, event: AstrMessageEvent):
        """按钮：直接使用消息里携带的 BIND- 码完成绑定。"""
        if not self._reply_allowed(event):
            return
        self._gc_state()
        getter = getattr(event, "get_button_interaction", None)
        interaction = getter() if callable(getter) else None
        data = getattr(interaction, "data", None) if interaction else None
        code = str(data.get("code") or "").strip().upper() \
            if isinstance(data, dict) else ""
        if not BIND_KEY_RE.fullmatch(code):
            yield self._reply(event, "bind/未查询到密钥", 密钥=code)
            return
        async for result in self._bind_key_flow(event, code):
            yield result

    @filter.button_action("sub2checkin")
    async def btn_checkin(self, event: AstrMessageEvent):
        """按钮：发起签到。"""
        if not self._reply_allowed(event):
            return
        self._gc_state()
        async for result in self._checkin_flow(event):
            yield result

    async def _apply_pending(self, key: str, user: dict) -> Optional[str]:
        """QQ 绑定完成后，应用 10 分钟内挂起的平台账号绑定。"""
        pending = self._pending_links.get(key)
        if not pending:
            return None
        self._pending_links.pop(key, None)
        if pending["expires"] < time.time():
            return self._tpl("link/超时文案")
        try:
            await self._bind_client().consume(pending["code"])
        except AdminAPIError as e:
            return self._tpl("link/不存在的绑定密钥文案", 原因=e)
        user["email"] = pending["email"]
        user["user_id"] = pending["user_id"]
        user["username"] = pending["username"]
        user["bound_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        await self._store.set(key, user)
        text = self._tpl("link/绑定成功文案",
                         账号=mask_email(user["email"]),
                         用户名=user["username"] or "无",
                         QQ号=user.get("qq") or "")
        revoked = 0
        if pending.get("mode") == "rebind":
            revoked = await self._revoke_other_qq(pending.get("user_id"), key)
        if revoked:
            text += "\n" + self._tpl("link/换绑成功提示")
        return text

    async def _revoke_other_qq(self, user_id, keep_key: str) -> int:
        """换绑成功后，解除同一站点账户下其他 QQ 号的绑定（保留签到历史）。"""
        if user_id is None:
            return 0
        target = str(user_id)
        removed = 0
        for key, user in self._store.all().items():
            if (key == keep_key or key.startswith("alias:")
                    or not isinstance(user, dict)):
                continue
            if (str(user.get("user_id") or "") != target
                    or not user.get("qq")):
                continue
            user["qq"] = ""
            user.pop("qq_bound_at", None)
            await self._store.set(key, user)
            self._pending_links.pop(key, None)
            removed += 1
        return removed

"""
CAS 统一身份认证 + 教务系统 SSO 协议登录处理器

完整跨域 SSO 链路（与浏览器行为一致）：

  ═══ 第一阶段：门户登录 ═══
  ① GET portal.cqnu.edu.cn → 302 → CAS 登录页
  ② GET CAS 登录页 → 获取 JSESSIONID(cas) + 隐藏字段
  ③ GET 验证码 → ddddocr 识别
  ④ DES-ECB 加密密码 (密钥=lt)
  ⑤ POST 登录 → 302 重定向链 → 获取 CASTGC(cas) + ST ticket
  ⑥ exchange-token API → 获取 fighter-auth-token + SESSION(portal)

  ═══ 第二阶段：教务系统 SSO ═══
  ⑦ 用 CASTGC cookie 访问 cas/login?service=jwglxt/sso/zllogin
     → CAS 自动认证 → 302 → jwglxt 的 sso/zllogin?ticket=ST-xxx
     → 获取 JSESSIONID(jwglxt)
  ⑧ 访问教务系统首页 → 获取选课控制参数 (xkkz_id 等)
  ⑨ 访问自主选课页面 → 可进行课程搜索/选课/退课操作
"""

import re
import base64
import time
import threading
import logging
from datetime import datetime
import requests
from bs4 import BeautifulSoup
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad
from urllib.parse import urlparse, parse_qs, urljoin, urlencode, unquote

import ddddocr


# ============================================================
# 常量
# ============================================================

CAS_HOST = "csxrz.cqnu.edu.cn"
CAS_BASE = f"https://{CAS_HOST}"
CAS_LOGIN = f"{CAS_BASE}/cas/login"
CAS_CAPTCHA = f"{CAS_BASE}/cas/verCode"
CAS_LOGOUT = f"{CAS_BASE}/cas/logout"

PORTAL_HOST = "yscs.cqnu.edu.cn"
PORTAL_BASE = f"https://{PORTAL_HOST}"
PORTAL_SAAS = f"{PORTAL_BASE}/saas"
GATEWAY = f"{PORTAL_BASE}/saas/gateway/fighter-middle/api"
PORTAL_GATEWAY = f"{PORTAL_BASE}/saas/gateway/fighter-portal/api"

JWXT_HOST = "jwglxt.cqnu.edu.cn"
JWXT_BASE = f"https://{JWXT_HOST}"
JWXT_PATH = f"{JWXT_BASE}/jwglxt"
JWXT_SSO = f"{JWXT_BASE}/sso/zllogin"
JWXT_INDEX = f"{JWXT_PATH}/xtgl/index_initMenu.html"
JWXT_XK_INDEX = f"{JWXT_PATH}/xsxk/zzxkyzb_cxZzxkYzbIndex.html"

# CAS service 参数 —— 登录成功后 CAS 会把浏览器重定向回这个地址
CAS_SERVICE = (
    f"{PORTAL_BASE}/saas/gateway/fighter-middle/api/integrate/uaap/cas/resolve-cas-return"
    f"?next=https%3A%2F%2F{PORTAL_HOST}%2Fsaas%2F%23%2FcasLogin%3Ffrom%3D%252Findex"
)

# 教务系统的 CAS service —— 门户点击教务系统时跳转的 URL
JWXT_CAS_SERVICE = f"{JWXT_BASE}/sso/zllogin"

# 日志
logger = logging.getLogger("jwxt")

# 验证码识别器（单例）
_OCR = None


def _get_ocr():
    global _OCR
    if _OCR is None:
        _OCR = ddddocr.DdddOcr(show_ad=False)
    return _OCR


# ============================================================
# 工具函数
# ============================================================


def _extract_ticket_from_url(url: str) -> str | None:
    """从 URL 中提取 CAS ST ticket。

    支持两种形式：
      - 查询参数: ?ticket=ST-xxx
      - hash fragment: #/casLogin?from=x&ticket=ST-xxx
    """
    # 先查普通查询参数
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    ticket = qs.get("ticket", [None])[0]
    if ticket:
        return ticket

    # 再查 hash fragment 中的查询参数（SPA 路由）
    fragment = parsed.fragment
    if fragment and "ticket=" in fragment:
        m = re.search(r"ticket=([^&]+)", fragment)
        if m:
            return unquote(m.group(1))

    return None


def _is_login_page(html: str) -> bool:
    """检查 HTML 是否是 CAS 登录页面"""
    return 'id="loginForm"' in html or "统一身份认证" in html


def _encrypt_password_des(password: str, lt: str) -> str:
    """DES-ECB-PKCS7 加密密码。

    与浏览器端 CryptoJS.DES.encrypt 行为一致：
      - 密钥：lt 的 UTF-8 编码，取前 8 字节
      - 模式：ECB
      - 填充：PKCS7
      - 输出：Base64 编码
    """
    key_bytes = lt.encode("utf-8")[:8]
    if len(key_bytes) < 8:
        key_bytes = key_bytes.ljust(8, b"\x00")

    cipher = DES.new(key_bytes, DES.MODE_ECB)
    padded = pad(password.encode("utf-8"), DES.block_size)
    encrypted = cipher.encrypt(padded)
    return base64.b64encode(encrypted).decode("utf-8")


def _build_abs_url(base: str, href: str) -> str:
    """把相对 URL 转为绝对 URL"""
    if href.startswith("http"):
        return href
    if href.startswith("//"):
        return f"https:{href}"
    return urljoin(base, href)


# ============================================================
# 请求限流适配器
# ============================================================

_MIN_REQUEST_INTERVAL = 0.5  # 同一 handler 的请求间隔（秒）


class _RateLimitAdapter(requests.adapters.HTTPAdapter):
    """Transport adapter: 保证同一 session 请求间隔 >= _MIN_REQUEST_INTERVAL。"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._last_time = 0.0
        self._lock = threading.Lock()

    def send(self, request, **kwargs):
        with self._lock:
            elapsed = time.time() - self._last_time
            if elapsed < _MIN_REQUEST_INTERVAL:
                time.sleep(_MIN_REQUEST_INTERVAL - elapsed)
            self._last_time = time.time()
        return super().send(request, **kwargs)


# ============================================================
# 核心登录类
# ============================================================


class CASLoginHandler:
    """CAS 协议登录处理器 —— 完全模拟浏览器登录流程"""

    def __init__(self):
        self.session = requests.Session()
        self.session.mount("http://", _RateLimitAdapter())
        self.session.mount("https://", _RateLimitAdapter())
        self.session.headers.update(
            {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0.0.0 Safari/537.36"
                ),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            }
        )

        # 账号信息（用于自动重登）
        self.student_id: str | None = None
        self._password: str | None = None
        self._relogin_count = 0
        self._max_relogin = 2

        # 线程锁 — 用于 SnatchTask 并发保护
        self._lock = threading.RLock()

        # 登录过程中提取的关键数据
        self.fighter_auth_token: str | None = None  # 门户 API 鉴权 token
        self.user_info: dict | None = None
        self.st_ticket: str | None = None

    # ---- 属性 ----

    @property
    def cookies(self) -> dict:
        return dict(self.session.cookies)

    # ---- Step 1: 获取登录页面 ----

    def _fetch_login_page(self, service_url: str = None) -> dict:
        """GET CAS 登录页面，提取 cookie 和隐藏表单字段"""
        params = {"service": service_url or CAS_SERVICE}
        resp = self.session.get(CAS_LOGIN, params=params, timeout=30)
        resp.raise_for_status()

        soup = BeautifulSoup(resp.text, "lxml")
        form = soup.find("form", id="loginForm")

        form_action = ""
        if form:
            form_action = form.get("action", "")
            if form_action.startswith("/"):
                form_action = CAS_BASE + form_action
            elif not form_action.startswith("http"):
                form_action = urljoin(CAS_LOGIN, form_action)

        hidden = {}
        for inp in soup.find_all("input", type="hidden"):
            hidden[inp.get("name", "")] = inp.get("value", "")

        return {
            "form_action": form_action,
            "lt": hidden.get("lt", ""),
            "execution": hidden.get("execution", ""),
            "qrValue": hidden.get("qrValue", ""),
            "_eventId": hidden.get("_eventId", "submit"),
        }

    # ---- Step 2: 验证码 ----

    def _fetch_captcha(self) -> bytes:
        """GET 验证码图片"""
        url = f"{CAS_CAPTCHA}?random={int(time.time() * 1000)}"
        resp = self.session.get(url, timeout=30)
        resp.raise_for_status()
        return resp.content

    def _solve_captcha(self, img_bytes: bytes) -> str:
        return _get_ocr().classification(img_bytes).strip()

    # ---- Step 3: 提交登录 ----

    def _submit_login(self, username: str, encrypted_password: str, captcha: str,
                      form_data: dict) -> requests.Response:
        """POST 登录表单，返回第一次响应（通常 302）"""
        post_url = form_data["form_action"] or CAS_LOGIN

        data = {
            "username": username,
            "password": encrypted_password,
            "authCode": captcha,
            "lt": form_data["lt"],
            "execution": form_data["execution"],
            "_eventId": form_data.get("_eventId", "submit"),
            "isQrSubmit": "false",
            "qrValue": "",          # 非扫码登录 → 空
            "isMobileLogin": "false",
        }

        resp = self.session.post(post_url, data=data, allow_redirects=False, timeout=30)
        return resp

    # ---- Step 4: 跟踪重定向链 ----

    def _follow_redirects(self, first_resp: requests.Response,
                          max_hops: int = 15) -> list[dict]:
        """手动跟踪 302 重定向链，记录每一步"""
        hops = []
        resp = first_resp
        base_for_relative = CAS_BASE

        for i in range(max_hops):
            hops.append({
                "status": resp.status_code,
                "url": resp.url,
                "location": resp.headers.get("Location", ""),
            })

            if resp.status_code not in (301, 302, 303, 307, 308):
                break

            loc = resp.headers.get("Location", "")
            if not loc:
                break

            # 计算绝对 URL
            if loc.startswith("http"):
                next_url = loc
            elif loc.startswith("//"):
                next_url = f"https:{loc}"
            elif loc.startswith("/"):
                # 判断属于 CAS 还是 Portal 的相对路径
                host = urlparse(resp.url).netloc or CAS_HOST
                next_url = f"https://{host}{loc}"
            else:
                next_url = urljoin(resp.url, loc)

            # 更新下一次相对路径的基准
            parsed = urlparse(next_url)
            base_for_relative = f"{parsed.scheme}://{parsed.netloc}"

            resp = self.session.get(next_url, allow_redirects=False, timeout=30)

        # 记录最后一跳
        hops.append({
            "status": resp.status_code,
            "url": resp.url,
            "location": resp.headers.get("Location", ""),
        })

        return hops

    # ---- Step 5: 交换 token ----

    def _exchange_token(self, ticket: str) -> str | None:
        """用 CAS ST ticket 向门户换取 fighter-auth-token"""
        url = f"{GATEWAY}/integrate/uaap/cas/exchange-token"
        params = {"token": ticket, "remember": "true"}

        resp = self.session.get(url, params=params, timeout=30)
        if resp.status_code != 200:
            return None

        data = resp.json()
        if data.get("code") != 200:
            return None

        # token 可能在 body.data 或响应头 fighter-auth-token 中
        token = data.get("data") or resp.headers.get("fighter-auth-token")
        return token

    # ---- Step 6: 获取用户信息 ----

    def _fetch_user_info(self) -> dict | None:
        """用 fighter-auth-token 调用用户信息接口"""
        if not self.fighter_auth_token:
            return None

        headers = {"fighter-auth-token": self.fighter_auth_token}
        url = f"{GATEWAY}/auth/user"
        params = {"appType": "fighter-portal"}

        resp = self.session.get(url, params=params, headers=headers, timeout=30)
        if resp.status_code != 200:
            return None

        data = resp.json()
        if data.get("code") != 200:
            return None

        # 响应结构: {"code":200, "data": {"subject": {...用户信息...}}}
        return data.get("data", {}).get("subject", {})

    # ---- 分步登录支持 ----

    def start_login_phase1(self, service_url: str = None) -> dict:
        """分步登录第一步：获取登录页面和验证码图片。

        返回 form_data 和 captcha 图片二进制，供 Web UI 展示。
        """
        result = {"success": False, "message": "", "captcha_image": None,
                  "captcha_mime": "image/png", "form_data": {}}

        try:
            form_data = self._fetch_login_page(service_url)
            if not form_data.get("lt"):
                result["message"] = "未获取到 CAS lt 字段"
                return result

            captcha_bytes = self._fetch_captcha()
            result["captcha_image"] = base64.b64encode(captcha_bytes).decode("utf-8")
            result["form_data"] = form_data
            result["success"] = True
            result["message"] = "已获取登录页面和验证码"
            # 保存中间状态供 phase2 使用
            self._save_login_state(form_data)
        except Exception as e:
            result["message"] = f"异常: {e}"

        return result

    def _save_login_state(self, form_data: dict):
        """保存登录中间状态，供后续步骤使用"""
        self._saved_form_data = form_data

    def login_phase2_submit(self, username: str, password: str,
                            captcha_code: str) -> dict:
        """分步登录第二步：使用 phase1 的 form_data 和用户输入的验证码完成登录。"""
        self.student_id = username
        self._password = password
        form_data = getattr(self, "_saved_form_data", {})
        if not form_data or not form_data.get("lt"):
            # fallback: 走完整登录流程
            return self.login(username, password, captcha_code=captcha_code)

        result = {"success": False, "message": "", "fighter_auth_token": None,
                  "user_info": None, "st_ticket": None, "cookies": {},
                  "redirect_url": "", "hops": [], "steps": []}

        try:
            # 直接使用 phase1 获取的表单数据提交
            enc_pwd = _encrypt_password_des(password, form_data["lt"])
            result["steps"].append({"step": "加密密码", "ok": True})

            resp = self._submit_login(username, enc_pwd, captcha_code, form_data)

            if resp.status_code == 200 and _is_login_page(resp.text):
                page = resp.text
                if "验证码" in page and ("错误" in page or "不正确" in page):
                    result["message"] = "验证码错误"
                elif "密码" in page and "错误" in page:
                    result["message"] = "密码错误"
                else:
                    result["message"] = "登录失败，请检查账号密码或刷新验证码重试"
                result["steps"].append({"step": "登录提交失败", "ok": False,
                                        "detail": result["message"]})
                return result

            result["steps"].append({"step": "提交登录表单", "ok": True,
                                    "status_code": resp.status_code})

            # 跟随重定向
            hops = self._follow_redirects(resp)
            result["hops"] = hops
            result["steps"].append({"step": f"重定向链 ({len(hops)} 跳)", "ok": True})

            # 提取 ST ticket
            st_ticket = None
            final_url = hops[-1]["url"] if hops else ""
            for hop in hops:
                for key in ("location", "url"):
                    t = _extract_ticket_from_url(hop.get(key, ""))
                    if t:
                        st_ticket = t
                        break
                if st_ticket:
                    break
            if not st_ticket:
                st_ticket = _extract_ticket_from_url(final_url)

            result["st_ticket"] = st_ticket
            result["redirect_url"] = final_url

            if not st_ticket:
                result["message"] = "登录可能失败：未获取到 CAS ST ticket"
                result["cookies"] = dict(self.session.cookies)
                return result

            result["steps"].append({"step": f"获取 ST ticket: {st_ticket[:30]}...", "ok": True})

            # 交换 token
            token = self._exchange_token(st_ticket)
            if not token:
                result["message"] = "exchange-token 失败"
                result["cookies"] = dict(self.session.cookies)
                return result

            self.fighter_auth_token = token
            self.st_ticket = st_ticket
            result["fighter_auth_token"] = token

            # 获取用户信息
            user_info = self._fetch_user_info()
            if user_info:
                self.user_info = user_info  # 保存原始数据
                # 解析 org 结构，提取学院 ID (jg_id)
                self._jg_id = None
                for org in user_info.get("orgs", []):
                    org_code = org.get("orgFullCode", "")
                    # 从 orgFullCode 中提取学院编号，如 kettle-org-bks-0516
                    m = re.search(r"bks-(\d{4})", org_code)
                    if m:
                        self._jg_id = m.group(1)
                        break

                result["user_info"] = {
                    "realname": user_info.get("realname", ""),
                    "username": user_info.get("username", ""),
                    "roles": [r.get("roleName", "") for r in user_info.get("roles", [])],
                    "orgs": [o.get("orgName", "") for o in user_info.get("orgs", [])],
                    "sex": user_info.get("sex", ""),
                    "jg_id": self._jg_id,
                }

            result["cookies"] = dict(self.session.cookies)
            result["success"] = True
            result["message"] = "登录成功"

        except requests.RequestException as e:
            result["message"] = f"网络请求异常: {e}"
            result["steps"].append({"step": "异常", "ok": False, "detail": str(e)})
        except Exception as e:
            result["message"] = f"未知异常: {e}"
            result["steps"].append({"step": "异常", "ok": False, "detail": str(e)})

        return result

    def _get_saved_login_state(self) -> dict:
        return getattr(self, "_saved_form_data", {})

    def login(self, username: str, password: str,
              captcha_code: str = None, max_retries: int = 5) -> dict:
        """CAS login with auto-retry on captcha failure."""
        result = {"success": False, "message": "",
                  "fighter_auth_token": None, "user_info": None,
                  "st_ticket": None, "cookies": {},
                  "redirect_url": "", "hops": [], "steps": []}
        self.student_id = username
        self._password = password
        for attempt in range(max_retries):
            try:
                form_data = self._fetch_login_page()
                if not form_data["lt"]:
                    result["message"] = "No CAS lt field"
                    return result
                captcha_bytes = self._fetch_captcha()
                code = captcha_code if captcha_code else self._solve_captcha(captcha_bytes)
                result["steps"].append({"step": "Captcha: " + code, "ok": True})
                enc_pwd = _encrypt_password_des(password, form_data["lt"])
                resp = self._submit_login(username, enc_pwd, code, form_data)
                if resp.status_code == 200 and _is_login_page(resp.text):
                    page = resp.text
                    if "验证码" in page and ("错误" in page or "不正确" in page):
                        if attempt < max_retries - 1:
                            result["steps"].append({"step": "Captcha " + code + " wrong, retry(" + str(attempt+2) + "/" + str(max_retries) + ")", "ok": False})
                            continue
                        result["message"] = "Captcha error (max retries)"
                    elif "密码" in page and "错误" in page:
                        result["message"] = "Password error"
                    elif "停用" in page or "锁定" in page:
                        result["message"] = "Account locked"
                    else:
                        result["message"] = "Login failed"
                    result["steps"].append({"step": "Login failed", "ok": False, "detail": result["message"]})
                    return result
                result["steps"].append({"step": "Login OK", "ok": True, "status_code": resp.status_code})
                hops = self._follow_redirects(resp)
                result["hops"] = hops
                st_ticket = None
                final_url = hops[-1]["url"] if hops else ""
                for hop in hops:
                    for key in ("location", "url"):
                        t = _extract_ticket_from_url(hop.get(key, ""))
                        if t: st_ticket = t; break
                    if st_ticket: break
                if not st_ticket:
                    st_ticket = _extract_ticket_from_url(final_url)
                result["st_ticket"] = st_ticket
                result["redirect_url"] = final_url
                if not st_ticket:
                    result["message"] = "No CAS ST ticket"
                    result["cookies"] = dict(self.session.cookies)
                    return result
                token = self._exchange_token(st_ticket)
                if not token:
                    result["message"] = "exchange-token failed"
                    result["cookies"] = dict(self.session.cookies)
                    return result
                self.fighter_auth_token = token
                self.st_ticket = st_ticket
                result["fighter_auth_token"] = token
                result["steps"].append({"step": "auth-token: " + token[:16] + "...", "ok": True})
                user_info = self._fetch_user_info()
                if user_info:
                    self.user_info = user_info
                    result["user_info"] = {
                        "realname": user_info.get("realname", ""),
                        "username": user_info.get("username", ""),
                        "roles": [r.get("roleName", "") for r in user_info.get("roles", [])],
                        "orgs": [o.get("orgName", "") for o in user_info.get("orgs", [])],
                        "sex": user_info.get("sex", ""),
                        "jg_id": getattr(self, "_jg_id", None),
                    }
                result["cookies"] = dict(self.session.cookies)
                result["success"] = True
                result["message"] = "Login success"
                break
            except requests.RequestException as e:
                result["message"] = "Network error: " + str(e)
                break
            except Exception as e:
                result["message"] = "Error: " + str(e)
                break
        return result

    # ================================================================
    # Phase 2: SSO to JWXT
    # ================================================================

    def _login_and_sso(self) -> dict:
        """内部方法：门户登录 + SSO 到教务系统的完整流程。"""
        if not self.student_id or not self._password:
            return {"success": False, "message": "缺少账号信息"}
        login_result = self.login(self.student_id, self._password)
        if not login_result["success"]:
            return {"success": False, "message": f"自动重登失败: {login_result['message']}"}
        return self.goto_jwxt()

    def _is_jwxt_session_alive(self) -> bool:
        """轻量检测 JWXT 会话是否存活（访问首页看是否返回登录页）。"""
        try:
            resp = self.session.get(JWXT_INDEX, params={"jsdm": "xs"},
                                    allow_redirects=False, timeout=10)
            if resp.status_code in (301, 302):
                loc = resp.headers.get("Location", "")
                if "login" in loc.lower() or CAS_HOST in loc:
                    return False
            if resp.status_code != 200:
                return False
            return "教学" in resp.text[:500]
        except Exception:
            return False

    def _ensure_jwxt_session(self, max_retries: int = 2) -> bool:
        """确保 JWXT 会话有效，失效时自动重登 + SSO。"""
        for attempt in range(max_retries):
            if self._is_jwxt_session_alive():
                return True
            result = self._login_and_sso()
            if result["success"]:
                return True
        return False

    def goto_jwxt(self) -> dict:
        """使用已有的 CASTGC cookie 自动 SSO 登录到教务系统。

        前提：必须先调用 login() 成功登录门户，获得 CASTGC cookie。

        流程（与浏览器一致）：
          ① 访问 cas/login?service=jwglxt/sso/zllogin
             → CAS 检测到 CASTGC cookie → 自动认证
             → 302 重定向到 jwglxt/sso/zllogin?ticket=ST-xxx
          ② jwglxt 的 SSO 端点验证 ST ticket
             → 设置 JSESSIONID (jwglxt 域名)
             → 302 重定向到教务系统首页 index_initMenu.html

        返回:
            dict { success, jwxt_jsessionid, redirect_url, hops, steps }
        """
        result = {
            "success": False,
            "message": "",
            "jwxt_jsessionid": None,
            "redirect_url": "",
            "hops": [],
            "steps": [],
        }

        try:
            # ① 通过 CAS SSO 跳转到教务系统
            cas_url = f"{CAS_LOGIN}?service={requests.utils.quote(JWXT_CAS_SERVICE, safe='')}"
            result["steps"].append({"step": "① CAS SSO → 教务系统", "ok": True,
                                    "url": cas_url})

            # 跟随重定向（会自动带上 CASTGC cookie）
            resp = self.session.get(cas_url, allow_redirects=True, timeout=30)
            final_url = resp.url
            result["redirect_url"] = final_url
            result["steps"].append({"step": f"② 最终到达", "ok": True,
                                    "url": final_url})

            # 检查是否成功到达教务系统
            if JWXT_HOST in final_url:
                # 获取 jwglxt 的 JSESSIONID（遍历所有 cookie 按域名匹配）
                jw_jsessionid = None
                cas_jsessionid = None
                for cookie in self.session.cookies:
                    if cookie.name == "JSESSIONID":
                        domain = cookie.domain or ""
                        if JWXT_HOST in domain:
                            jw_jsessionid = cookie.value
                        elif CAS_HOST in domain:
                            cas_jsessionid = cookie.value

                result["jwxt_jsessionid"] = jw_jsessionid
                result["success"] = True
                result["message"] = "成功进入教务系统"
                result["steps"].append({"step": f"③ Cookie: CAS={cas_jsessionid[:20] if cas_jsessionid else 'N/A'}... "
                                                f"JWXT={jw_jsessionid[:20] if jw_jsessionid else 'N/A'}...",
                                        "ok": True})
            elif "login" in final_url.lower():
                result["message"] = "CASTGC 可能已过期，需要重新登录门户"
                result["steps"].append({"step": "SSO 失败，回到登录页", "ok": False})
            else:
                result["message"] = f"未到达教务系统，当前 URL: {final_url}"
                result["steps"].append({"step": "未到达预期页面", "ok": False})

        except requests.RequestException as e:
            result["message"] = f"网络请求异常: {e}"
            result["steps"].append({"step": "异常", "ok": False, "detail": str(e)})
        except Exception as e:
            result["message"] = f"未知异常: {e}"
            result["steps"].append({"step": "异常", "ok": False, "detail": str(e)})

        return result

    def goto_course_selection(self) -> dict:
        """进入自主选课页面。

        前提：必须先调用 goto_jwxt() 成功获取教务系统 JSESSIONID。

        返回:
            dict { success, html, xk_params, ... }
        """
        result = {
            "success": False,
            "message": "",
            "xk_params": {},   # 选课相关参数（xkkz_id, xklc 等）
            "steps": [],
        }

        try:
            # ① 确保 JWXT 会话有效（自动重登）
            if not self._is_jwxt_session_alive():
                result["steps"].append({"step": "① JWXT 会话已过期，自动重登", "ok": True})
                if not self._ensure_jwxt_session():
                    result["message"] = "自动重登失败，请手动重新登录"
                    result["steps"].append({"step": "自动重登失败", "ok": False})
                    return result

            # ② 先访问教务系统首页获取选课入口参数
            params = {"jsdm": "xs"}
            resp = self.session.get(JWXT_INDEX, params=params, timeout=30)
            result["steps"].append({"step": "② 访问教务系统首页", "ok": True})

            # ③ 访问自主选课页面（模拟 clickMenu('N253512', '/xsxk/...')）
            xk_params = {"gnmkdm": "N253512", "layout": "default"}
            resp = self.session.get(JWXT_XK_INDEX, params=xk_params, timeout=30)

            if resp.status_code != 200:
                result["message"] = f"选课页面返回 {resp.status_code}"
                result["steps"].append({"step": "③ 访问选课页面", "ok": False})
                return result

            result["steps"].append({"step": "③ 进入自主选课页面", "ok": True})

            # ③ 获取选课控制参数 —— 调用主页面 Display API
            display_url = f"{JWXT_PATH}/xsxk/zzxkyzb_cxZzxkYzbDisplay.html"
            # 先从已选课程接口获取学生选课信息，拿到需要的参数
            xk_info = self._get_xk_student_info()
            if xk_info:
                result["xk_params"].update(xk_info)

            result["success"] = True
            result["message"] = "已进入自主选课页面"

        except requests.RequestException as e:
            result["message"] = f"网络请求异常: {e}"
            result["steps"].append({"step": "异常", "ok": False, "detail": str(e)})
        except Exception as e:
            result["message"] = f"未知异常: {e}"
            result["steps"].append({"step": "异常", "ok": False, "detail": str(e)})

        return result

    def _get_xk_student_info(self, kklxdm: str = None, use_cache: bool = True) -> dict:
        """获取学生选课信息参数。use_cache=True 时若缓存未过期则复用。"""
        now = time.time()
        if use_cache:
            cached = getattr(self, '_cached_params', None)
            cache_ts = getattr(self, '_cached_params_ts', 0)
            if cached and (now - cache_ts) < 5 and (not kklxdm or cached.get("kklxdm") == kklxdm):
                return dict(cached)
        params = {}

        # ① 从 Index 页面获取基础参数 + 解析所有 tab 映射
        try:
            resp = self.session.get(
                JWXT_XK_INDEX,
                params={"gnmkdm": "N253512", "layout": "default"},
                timeout=30,
            )
            soup = BeautifulSoup(resp.text, "lxml")
            for inp in soup.find_all("input", type="hidden"):
                name, val = inp.get("name", ""), inp.get("value", "")
                if val:
                    params[name] = val
            # JS mapping: first* → actual field name
            mapping = {
                "firstXkkzXh": "xkkz_xh", "firstXkkzId": "xkkz_id",
                "firstKklxdm": "kklxdm", "firstNjdmId": "njdm_id",
                "firstZyhId": "zyh_id",
            }
            for src, dst in mapping.items():
                if params.get(src) and not params.get(dst):
                    params[dst] = params[src]

            # 从页面标题提取学期信息
            heading = soup.find(["h5", "h4", "h3", "span", "div"],
                                string=re.compile(r"\d{4}-\d{4}\s*学年"))
            if heading:
                text = heading.get_text(strip=True)
                m = re.match(r"(\d{4})-\d{4}\s*学年\s*(\d)\s*学期", text)
                if m:
                    params["xkxnm"] = m.group(1)
                    params["xkxqm"] = m.group(2)

            # 解析所有 tab 的 queryCourse onclick → {kklxdm: {xkkz_id, njdm_id, zyh_id, xkkz_xh}}
            if not hasattr(self, '_tab_params'):
                self._tab_params = {}
            for a in soup.select("#nav_tab a[onclick]"):
                m = re.search(
                    r"queryCourse\(this,'([^']*)','([^']*)','([^']*)','([^']*)','([^']*)'\)",
                    a.get("onclick", ""))
                if m:
                    self._tab_params[m.group(1)] = {
                        "kklxdm": m.group(1), "xkkz_id": m.group(2),
                        "njdm_id": m.group(3), "zyh_id": m.group(4),
                        "xkkz_xh": m.group(5),
                    }
        except Exception:
            pass

        # ② 如果指定了 kklxdm，用 tab 参数覆盖基础值
        if kklxdm:
            tp = (getattr(self, '_tab_params', None) or {}).get(kklxdm)
            if tp:
                for key in ("xkkz_id", "njdm_id", "zyh_id", "xkkz_xh"):
                    if tp.get(key):
                        params[key] = tp[key]
                params["kklxdm"] = kklxdm
                self._xkkz_id = tp.get("xkkz_id", "")

        # ③ 从 Display API 获取 rwlx/xkly/xkkz_xh（不覆盖 tab 的 xkkz_id/njdm/zyh）
        _tab_only = {"xkkz_id", "njdm_id", "zyh_id", "kklxdm"}
        try:
            req_kklxdm = kklxdm or params.get("kklxdm", "01")
            data = {
                "xkkz_id": params.get("xkkz_id", ""),
                "kklxdm": req_kklxdm,
                "xszxzt": "1",
                "njdm_id": params.get("njdm_id", ""),
                "zyh_id": params.get("zyh_id", ""),
                "kspage": "0", "jspage": "0",
            }
            resp = self.session.post(
                f"{JWXT_PATH}/xsxk/zzxkyzb_cxZzxkYzbDisplay.html",
                params={"gnmkdm": "N253512"}, data=data, timeout=30,
            )
            soup = BeautifulSoup(resp.text, "lxml")
            for inp in soup.find_all("input", type="hidden"):
                name, val = inp.get("name", ""), inp.get("value", "")
                if val and name not in _tab_only:
                    params[name] = val
            logger.info("Display(%s): rwlx=%s xkly=%s xkkz_id=%s xkkz_xh=%s",
                         req_kklxdm, params.get("rwlx"), params.get("xkly"),
                         (params.get("xkkz_id") or "")[:20],
                         (params.get("xkkz_xh") or "")[:20])
            if params.get("xkkz_id"):
                self._xkkz_id = params["xkkz_id"]
        except Exception as e:
            logger.warning("_get_xk_student_info Display API 失败: %s", e)
        # 缓存结果（30 秒内复用）
        self._cached_params = dict(params)
        self._cached_params_ts = time.time()
        return params

    # ================================================================
    # 选课操作 API
    # ================================================================

    def query_courses(self, kklxdm: str = "01", njdm_id: str = "2024",
                      zyh_id: str = "1604", xkkz_id: str = None,
                      search_text: str = "", page: int = 0) -> dict:
        """搜索可选课程。

        返回:
            dict { success, courses, ... }
        """
        result = {"success": False, "message": "", "courses": []}

        try:
            url = f"{JWXT_PATH}/xsxk/zzxkyzb_cxZzxkYzbDisplay.html"
            data = {
                "xkkz_id": xkkz_id or "",
                "kklxdm": kklxdm,
                "xszxzt": "1",
                "njdm_id": njdm_id,
                "zyh_id": zyh_id,
                "kspage": str(page),
                "jspage": "0",
            }
            resp = self.session.post(
                url, params={"gnmkdm": "N253512"}, data=data, timeout=30
            )

            if resp.status_code != 200:
                result["message"] = f"查询返回 {resp.status_code}"
                return result

            # 解析 HTML 获取课程列表
            soup = BeautifulSoup(resp.text, "lxml")
            courses = self._parse_course_list(soup)
            result["courses"] = courses
            result["success"] = True
            result["message"] = f"找到 {len(courses)} 门课程"

        except Exception as e:
            result["message"] = f"查询异常: {e}"

        return result

    def _parse_course_list(self, soup: BeautifulSoup) -> list:
        """从 HTML 中解析课程列表"""
        courses = []
        # 查找课程列表项
        for item in soup.select(".list-group-item, .course-item, [class*=kcinfo]"):
            course = {}
            # 课程号
            kch = item.select_one("[class*=kch], .kch")
            if kch:
                course["kch"] = kch.text.strip()
            # 课程名
            kcm = item.select_one("[class*=kcm], .kcm, h5, h6")
            if kcm:
                course["kcm"] = kcm.text.strip()
            # 教师
            teacher = item.select_one("[class*=teacher], .teacher, [class*=jsxx]")
            if teacher:
                course["teacher"] = teacher.text.strip()
            # 上课时间
            time_el = item.select_one("[class*=time], .time, [class*=sksj]")
            if time_el:
                course["sksj"] = time_el.text.strip()
            if course:
                courses.append(course)
        return courses

    def _get_display_params(self, kklxdm: str = None) -> dict:
        """获取选课控制参数。指定 kklxdm 时直接传给 _get_xk_student_info，
        确保 xkkz_id/rwlx/xkly 使用该 tab 的正确值。"""
        effective = kklxdm or getattr(self, '_kklxdm', None)
        params = self._get_xk_student_info(kklxdm=effective)

        njdm_from_id = (self.student_id or "2024")[:4]
        current_year = str(datetime.now().year)

        params.setdefault("kklxdm", effective or "01")
        params.setdefault("njdm_id", njdm_from_id)
        params.setdefault("zyh_id", "1604")
        params.setdefault("xkxnm", current_year)
        params.setdefault("xkxqm", "1")
        params.setdefault("jg_id", getattr(self, "_jg_id", None) or "")
        params.setdefault("xqh_id", "2")
        params.setdefault("xz", "4")
        params.setdefault("ccdm", "3")

        params.setdefault("bh_id", "197E48F7E5D9222DE065000000000001")
        params.setdefault("zyfx_id", "wfx")
        params.setdefault("cdrlkz", "0")
        params.setdefault("rlzlkz", "1")
        params.setdefault("xklc", "1")
        params.setdefault("bklx_id", "0")
        params.setdefault("rlkz", "0")
        params.setdefault("xkzgbj", "0")
        params.setdefault("rwlx", "1")
        params.setdefault("xkly", "1")
        return params

    def get_selected_courses(self) -> dict:
        """通过 ChoosedDisplay JSON API 获取已选课程列表。

        返回: {success, courses: [{kch, kcmc, jxbmc, jsxx, xf, sksj, jxdd, ...}], total_credits}
        """
        result = {"success": False, "message": "", "courses": [], "total_credits": 0.0}
        with self._lock:
            try:
                dp = self._get_display_params()
                data = {k: dp[k] for k in (
                    "jg_id", "zyh_id", "njdm_id", "bh_id", "zyfx_id",
                    "xz", "ccdm", "xqh_id", "xkxnm", "xkxqm", "xkly"
                ) if k in dp}

                resp = self.session.post(
                    f"{JWXT_PATH}/xsxk/zzxkyzb_cxZzxkYzbChoosedDisplay.html",
                    params={"gnmkdm": "N253512"}, data=data, timeout=30,
                )
                if "json" not in resp.headers.get("Content-Type", ""):
                    result["message"] = f"非 JSON 响应 (Content-Type: {resp.headers.get('Content-Type','?')})"
                    return result

                raw = resp.json()
                if not isinstance(raw, list):
                    result["message"] = f"意外响应: {type(raw).__name__}"
                    return result

                courses = []
                total_xf = 0.0
                for item in raw:
                    xf = float(item.get("xf", 0) or 0)
                    total_xf += xf
                    courses.append({
                        "kch": item.get("kch", ""),
                        "kcmc": item.get("kcmc", ""),
                        "jxbmc": item.get("jxbmc", ""),
                        "jxb_id": item.get("jxb_id", ""),
                        "do_jxb_id": item.get("do_jxb_id", ""),
                        "jsxx": item.get("jsxx", ""),
                        "xf": xf,
                        "sksj": item.get("sksj", ""),
                        "jxdd": item.get("jxdd", ""),
                        "jxbrs": item.get("jxbrs", ""),
                        "yxzrs": item.get("yxzrs", ""),
                        "kklxmc": item.get("kklxmc", ""),
                        "sxbj": item.get("sxbj", ""),
                    })
                result["courses"] = courses
                result["total_credits"] = round(total_xf, 2)
                result["success"] = True
                result["message"] = f"已选 {len(courses)} 门课, 共 {total_xf} 学分"
            except Exception as e:
                result["message"] = f"获取已选课程异常: {e}"
        return result

    def get_xk_summary(self) -> dict:
        """获取选课摘要：轮次/时间/学分/课程列表。

        数据来源：
          ① Display 页面 → 选课控制参数 (xklc, xkkssj, xkjssj, kklxdm...)
          ② ChoosedDisplay JSON API → 已选课程详情 + 学分
        """
        result = {
            "success": False, "message": "",
            "round": "", "round_name": "",
            "xk_start": "", "xk_end": "",
            "is_in_xk_time": False,
            "selected_credits": "", "max_credits": "",
            "selected_count": 0,
            "courses": [],
            "xk_params": {},
        }
        try:
            # ① Display 页面 → 控制参数
            dp = self._get_display_params()
            result["xk_params"] = dp
            result["round"] = dp.get("xklc", "")
            result["round_name"] = dp.get("xklcmc", "")
            result["xk_start"] = dp.get("xkkssj", "")
            result["xk_end"] = dp.get("xkjssj", "")
            result["is_in_xk_time"] = dp.get("isinxksj", "0") == "1"

            # ② ChoosedDisplay JSON → 已选课程
            sel = self.get_selected_courses()
            if sel["success"]:
                result["selected_count"] = len(sel["courses"])
                result["selected_credits"] = str(sel["total_credits"])
                result["courses"] = sel["courses"]

            # ③ 学期标题信息从 Index 页面获取
            try:
                resp = self.session.get(
                    JWXT_XK_INDEX,
                    params={"gnmkdm": "N253512", "layout": "default"},
                    timeout=15,
                )
                soup = BeautifulSoup(resp.text, "lxml")
                for tag in soup.find_all(["h5", "h4", "h3"]):
                    text = tag.get_text(strip=True)
                    if "学年" in text and "学期" in text:
                        result["semester"] = text[:200]
                        m = re.search(r"最高\s*([\d.]+)", text)
                        if m:
                            result["max_credits"] = m.group(1)
                        break
            except Exception:
                pass

            result["success"] = True
            parts = [f"第{result['round']}轮"]
            if result.get("semester"):
                parts.append(result["semester"][:60])
            parts.append(f"已选{result['selected_credits']}学分/{result['selected_count']}门课")
            result["message"] = " | ".join(parts)

        except Exception as e:
            result["message"] = f"获取摘要异常: {e}"
        return result

    # ================================================================
    # 第三阶段：选课操作（搜索/展开/选课/退课）
    # ================================================================

    def search_courses(self, kklxdm: str = "01", kcgs_list: list = None,
                       yl_list: list = None, jspage: int = 1000,
                       kspage: int = 1, search_text: str = "",
                       **extra_filters) -> dict:
        """通过 PartDisplay JSON API 搜索可选课程。

        参数:
            kklxdm:      课程类型 (01=主修, 07=通识选修等)
            kcgs_list:   课程归属筛选列表（多选，可为空）
            yl_list:     有无余量 ["1"]=有 ["0"]=无（None=不限）
            jspage:      每页数量（建议 1000+）
            kspage:      页码（从 1 开始）
            search_text: 搜索文本（课程号/名称/教师）
            **extra_filters: 其他过滤参数 (如 rlkz, xkzgbj 等)

        返回:
            {success, courses: [{kch_id, kcmc, kch, jxb_id, jxbxf, xf,
                                 yxzrs, rwzxs, jxbzls, kklxdm, kcgs, ...}],
             total_count, page_info}
        """
        result = {"success": False, "message": "", "courses": [],
                   "total_count": 0}

        with self._lock:
            if not self._ensure_jwxt_session():
                result["message"] = "教务系统会话已失效，自动修复失败"
                return result

            try:
                dp = self._get_display_params(kklxdm=kklxdm)

                data = {
                    "rwlx": dp.get("rwlx") or extra_filters.get("rwlx") or "1",
                    "xkly": dp.get("xkly") or extra_filters.get("xkly") or "1",
                    "xklc": dp.get("xklc", "1"),
                    "bklx_id": extra_filters.get("bklx_id") or dp.get("bklx_id", "0"),
                    "sfkkjyxdxnxq": "0",
                    "kzkcgs": "0",
                    "xqh_id": dp.get("xqh_id", "2"),
                    "jg_id": dp["jg_id"],
                    "njdm_id_1": dp["njdm_id"],
                    "zyh_id_1": dp["zyh_id"],
                    "gnjkxdnj": "0",
                    "zyh_id": dp["zyh_id"],
                    "zyfx_id": dp["zyfx_id"],
                    "njdm_id": dp["njdm_id"],
                    "bh_id": dp.get("bh_id", ""),
                    "bjgkczxbbjwcx": "0",
                    "xbm": "1", "xslbdm": "wlb", "mzm": "01",
                    "xz": dp.get("xz", "4"),
                    "ccdm": dp.get("ccdm", "3"),
                    "xsbj": "0",
                    "sfkknj": "0", "sfkkzy": "0", "kzybkxy": "0",
                    "sfznkx": "0", "zdkxms": "0", "sfkxq": "0",
                    "bhbcyxkjxb": "0", "sfkcfx": "0",
                    "kkbk": "0", "kkbkdj": "0", "bklbkcj": "0",
                    "sfkgbcx": "0", "sfrxtgkcxd": "0",
                    "tykczgxdcs": "0",
                    "xkxnm": dp["xkxnm"], "xkxqm": dp["xkxqm"],
                    "kklxdm": kklxdm,
                    "bbhzxjxb": "0", "zxgbxkkg": "0",
                    "xkkz_id": dp.get("xkkz_id") or extra_filters.get("xkkz_id") or "",
                    "rlkz": extra_filters.get("rlkz", "0"),
                    "xkzgbj": extra_filters.get("xkzgbj", "0"),
                    "kspage": str(kspage),
                    "jspage": str(jspage),
                    "jxbzb": "",
                }

                # kcgs 多选参数
                if kcgs_list:
                    for i, v in enumerate(kcgs_list):
                        data[f"kcgs_list[{i}]"] = str(v)

                # 有无余量
                if yl_list:
                    for i, v in enumerate(yl_list):
                        data[f"yl_list[{i}]"] = str(v)

                # 搜索文本（浏览器用 filter_list[0]，不是 jxbzb）
                if search_text:
                    data["filter_list[0]"] = search_text

                # xkkz_xh 安全签名（每次请求必须带，来自主页面）
                xkkz_xh = dp.get("xkkz_xh", "")
                if xkkz_xh:
                    data["xkkz_xh"] = xkkz_xh

                resp = self.session.post(
                    f"{JWXT_PATH}/xsxk/zzxkyzb_cxZzxkYzbPartDisplay.html",
                    params={"gnmkdm": "N253512"}, data=data, timeout=30,
                )

                logger.info("PartDisplay: kklxdm=%s rwlx=%s xkly=%s xkkz_id=%s xkkz_xh=%s search=%s",
                             data.get("kklxdm"), data.get("rwlx"), data.get("xkly"),
                             (data.get("xkkz_id") or "")[:20],
                             (data.get("xkkz_xh") or "")[:20],
                             data.get("filter_list[0]", ""))

                if "json" not in resp.headers.get("Content-Type", ""):
                    result["message"] = "非 JSON 响应"
                    return result

                body = resp.json()
                if body.get("flag") != "1":
                    result["message"] = f"响应 flag={body.get('flag')}"
                    return result

                courses = []
                for item in body.get("tmpList", []):
                    courses.append({
                        "kch_id": item.get("kch_id", ""),
                        "kch": item.get("kch", ""),
                        "kcmc": item.get("kcmc", ""),
                        "jxb_id": item.get("jxb_id", ""),
                        "jxbmc": item.get("jxbmc", ""),
                        "xf": item.get("xf", ""),
                        "jxbxf": item.get("jxbxf", ""),
                        "jxbzls": item.get("jxbzls", "1"),
                        "yxzrs": item.get("yxzrs", ""),
                        "rwzxs": item.get("rwzxs", ""),
                        "kklxdm": item.get("kklxdm", kklxdm),
                        "kzmc": item.get("kzmc", ""),
                        "kcrow": item.get("kcrow", ""),
                        "cxbj": item.get("cxbj", "0"),
                        "fxbj": item.get("fxbj", "0"),
                        "xxkbj": item.get("xxkbj", "0"),
                        "zcongbj": item.get("zcongbj", "0"),
                        "sftj": item.get("sftj", ""),
                    })
                result["courses"] = courses
                result["total_count"] = len(courses)
                result["success"] = True
                result["message"] = f"找到 {len(courses)} 门课程"
            except Exception as e:
                result["message"] = f"搜索异常: {e}"
        return result

    def expand_course(self, kch_id: str, kklxdm: str = "01",
                       xkkz_id: str = "") -> dict:
        """展开课程详情。kklxdm 和 xkkz_id 需与当前 tab 一致。"""
        result = {"success": False, "message": "", "details": []}
        with self._lock:
            if not self._ensure_jwxt_session():
                result["message"] = "教务系统会话已失效，自动修复失败"
                return result
            try:
                dp = self._get_display_params(kklxdm=kklxdm)
                data = {
                    "rwlx": dp.get("rwlx", "1"),
                    "xkly": dp.get("xkly", "1"),
                    "bklx_id": dp.get("bklx_id", "0"),
                    "sfkkjyxdxnxq": "0", "kzkcgs": "0",
                    "xqh_id": dp.get("xqh_id", "2"),
                    "jg_id": dp["jg_id"],
                    "zyh_id": dp["zyh_id"],
                    "zyfx_id": dp["zyfx_id"],
                    "txbsfrl": "0",
                    "njdm_id": dp["njdm_id"],
                    "bh_id": dp.get("bh_id", ""),
                    "xbm": "1", "xslbdm": "wlb", "mzm": "01",
                    "xz": dp.get("xz", "4"), "ccdm": dp.get("ccdm", "3"),
                    "xsbj": "0",
                    "sfkknj": "0", "gnjkxdnj": "0",
                    "sfkkzy": "0", "kzybkxy": "0",
                    "sfznkx": "0", "zdkxms": "0", "sfkxq": "0",
                    "bhbcyxkjxb": "0", "sfkcfx": "0",
                    "bbhzxjxb": "0",
                    "kkbk": "0", "kkbkdj": "0", "bklbkcj": "0",
                    "xkxnm": dp["xkxnm"], "xkxqm": dp["xkxqm"],
                    "xkxskcgskg": "0",
                    "rlkz": "0", "cdrlkz": "0",
                    "cxcykclxxskg": "0", "rlzlkz": "1",
                    "kklxdm": kklxdm,
                    "kch_id": kch_id,
                    "jxbzcxskg": "0",
                    "zxgbxkkg": "0",
                    "xklc": dp.get("xklc", "1"),
                    "xkkz_id": xkkz_id or dp.get("xkkz_id", ""),
                    "cxbj": "0", "fxbj": "0",
                }

                resp = self.session.post(
                    f"{JWXT_PATH}/xsxk/zzxkyzbjk_cxJxbWithKchZzxkYzb.html",
                    params={"gnmkdm": "N253512"}, data=data, timeout=30,
                )

                if "json" not in resp.headers.get("Content-Type", ""):
                    result["message"] = "非 JSON 响应"
                    return result

                raw = resp.json()
                if not isinstance(raw, list):
                    logger.warning("expand非列表: kch_id=%s kklxdm=%s xkkz_id=%s rwlx=%s raw=%s",
                                   kch_id, kklxdm, data.get("xkkz_id", ""),
                                   data.get("rwlx", ""), str(raw)[:200])
                    result["message"] = f"意外响应: {type(raw).__name__}"
                    return result

                details = []
                for item in raw:
                    details.append({
                        "jxb_id": item.get("jxb_id", ""),
                        "do_jxb_id": item.get("do_jxb_id", ""),
                        "jsxx": item.get("jsxx", ""),
                        "sksj": item.get("sksj", ""),
                        "jxdd": item.get("jxdd", ""),
                        "yxzrs": item.get("yxzrs", ""),
                        "jxbrl": item.get("jxbrl", ""),
                        "dsfrl": item.get("dsfrl", "0"),
                        "xf": item.get("xf", ""),
                        "jxms": item.get("jxms", ""),
                        "kclbmc": item.get("kclbmc", ""),
                        "kcxzmc": item.get("kcxzmc", ""),
                        "kkxymc": item.get("kkxymc", ""),
                        "xqumc": item.get("xqumc", ""),
                        "yqmc": item.get("yqmc", ""),
                        "sjsfsj": item.get("sjsfsj", "0"),
                        "fxbj": item.get("fxbj", "0"),
                        "cxbj": item.get("cxbj", "0"),
                        "bxbj": item.get("bxbj", "0"),
                        "fjxb_id": item.get("fjxb_id", "0"),
                    })
                result["details"] = details
                result["success"] = True
                result["message"] = f"课程展开: {len(details)} 个教学班"
            except Exception as e:
                result["message"] = f"展开课程异常: {e}"
        return result

    def select_course(self, do_jxb_id: str, kch_id: str,
                      jxb_id: str = "", kcmc: str = "",
                      qz: int = 1, jcxx_ids: list = None,
                      jxbzls: str = "1") -> dict:
        """选课。支持普通课程和多子班分流课程。

        jxbzls>1 时走分流 popup 流程:
          ① POST zzxkyzb_xkZyZzxkYzbZjxb.html → 获取选择表单
          ② POST ZzxkYzb_xkBcZyZzxkYzb.html → 提交选课
        """
        result = {"success": False, "message": "", "flag": ""}
        with self._lock:
            if not self._ensure_jwxt_session():
                result["message"] = "教务系统会话已失效，自动修复失败"
                return result
            try:
                dp = self._get_display_params()

                # 多子班分流课程
                if int(jxbzls) > 1:
                    # 如果前端已拼接好 do_jxb_id（含逗号），直接提交
                    if "," in do_jxb_id:
                        return self._submit_select(kch_id, kcmc, do_jxb_id,
                                                    dp, sxbj="1", qz="0")
                    return self._select_course_fenliu(jxb_id, do_jxb_id,
                                                       kch_id, kcmc, jxbzls)

                # 普通课程 → 直接选课
                return self._submit_select(kch_id, kcmc, do_jxb_id, dp, sxbj="0", qz=str(qz))
            except Exception as e:
                result["message"] = f"选课异常: {e}"
            return result

    def get_fenliu_sub_classes(self, kch_id: str, jxb_id: str,
                                 do_jxb_id: str, jxbzls: str) -> dict:
        """Get sub-class options for fenliu popup."""
        import os, json as jmod
        result = {"success": False, "message": "", "sub_classes": []}
        with self._lock:
            if not self._ensure_jwxt_session():
                result["message"] = "教务系统会话已失效，自动修复失败"
                return result

            debug_enabled = os.environ.get("JWXT_DEBUG", "").lower() in ("1", "true", "yes")
            debug_dir = os.path.join(os.path.dirname(__file__), "data") if debug_enabled else None

            def _save_debug(name, resp):
                if not debug_enabled:
                    return
                os.makedirs(debug_dir, exist_ok=True)
                path = os.path.join(debug_dir, f"fenliu_{name}.txt")
                with open(path, "w", encoding="utf-8") as f:
                    f.write(f"Status: {resp.status_code}\n")
                    f.write(f"Headers: {dict(resp.headers)}\n\n")
                    f.write(f"Body:\n{resp.text[:5000]}")
                logger.debug("fenliu debug %s saved to %s", name, path)

            try:
                dp = self._get_display_params()

                # ① TitleMsg pre-check (bj=7)
                tm_data = {
                    "jxb_ids": do_jxb_id, "xkxnm": dp["xkxnm"],
                    "xkxqm": dp["xkxqm"], "bj": "7",
                    "kch_id": kch_id, "njdm_id": dp["njdm_id"],
                    "zyh_id": dp["zyh_id"], "kklxdm": dp.get("kklxdm", "01"),
                }
                tm_resp = self.session.post(
                    f"{JWXT_PATH}/xsxk/zzxkyzb_cxXkTitleMsg.html",
                    params={"gnmkdm": "N253512"}, data=tm_data, timeout=30,
                )
                _save_debug("1_title_msg", tm_resp)

                # ② Popup form
                popup_data = {
                    "jxb_id": jxb_id, "do_jxb_id": do_jxb_id,
                    "jxbzls": jxbzls, "rwlx": dp.get("rwlx", "1"),
                    "zcongbj": "0", "syqz": "100",
                    "rlkz": dp.get("rlkz", "0"), "fxbj": "0",
                    "cxbj": "0", "rlzlkz": dp.get("rlzlkz", "1"),
                    "cdrlkz": dp.get("cdrlkz", "0"),
                }
                popup_resp = self.session.post(
                    f"{JWXT_PATH}/xsxk/zzxkyzb_xkZyZzxkYzbZjxb.html",
                    params={"gnmkdm": "N253512",
                            "time": str(int(time.time() * 1000))},
                    data=popup_data, timeout=30,
                )
                _save_debug("2_popup_form", popup_resp)

                # ③ Display sub-classes JSON (jxb_id = 弹窗用长 hash = do_jxb_id)
                display_data = {
                    "xkxnm": dp["xkxnm"], "xkxqm": dp["xkxqm"],
                    "xkly": dp.get("xkly", "1"), "jxb_id": do_jxb_id,
                    "jxbzls": jxbzls, "cdrlkz": dp.get("cdrlkz", "0"),
                    "rlkz": dp.get("rlkz", "0"),
                    "rlzlkz": dp.get("rlzlkz", "1"),
                    "rwlx": dp.get("rwlx", "1"), "syqz": "100",
                    "zyfx_id": dp.get("zyfx_id", "wfx"),
                    "bh_id": dp.get("bh_id", ""), "zyh_id": dp["zyh_id"],
                    "txbsfrl": "0", "njdm_id": dp["njdm_id"],
                    "sfkknj": "0", "gnjkxdnj": "0", "sfkkzy": "0",
                    "sfznkx": "0", "kklxdm": dp.get("kklxdm", "01"),
                    "bklx_id": dp.get("bklx_id", "0"),
                    "xklc": dp.get("xklc", "1"),
                    "kkbk": "0", "kkbkdj": "0", "bklbkcj": "0",
                    "bhbcyxkjxb": "0", "fxbj": "0", "cxbj": "0",
                    "kzybkxy": "0", "zcongbj": "0",
                }
                disp_resp = self.session.post(
                    f"{JWXT_PATH}/xsxk/zzxkyzb_xkZyDisplayZzxkYzbZjxb.html",
                    params={"gnmkdm": "N253512"}, data=display_data, timeout=30,
                )
                _save_debug("3_display_json", disp_resp)

                if "json" not in disp_resp.headers.get("Content-Type", ""):
                    result["message"] = f"display API not JSON (CT={disp_resp.headers.get('Content-Type','?')})"
                    return result
                sub_list = disp_resp.json()
                if not isinstance(sub_list, list) or not sub_list:
                    result["message"] = "no sub-class data"
                    return result
                for item in sub_list:
                    result["sub_classes"].append({
                        "do_jxb_id": item.get("do_jxb_id", ""),
                        "jxb_id": item.get("jxb_id", ""),
                        "jxbmc": item.get("jxbmc", ""),
                        "xsmc": item.get("xsmc", ""),
                        "jsxx": item.get("jsxx", ""),
                        "sksj": item.get("sksj", ""),
                        "jxdd": item.get("jxdd", ""),
                        "jxbrl": item.get("jxbrl", ""),
                        "jxbrs": item.get("jxbrs", ""),
                        "yxzrs": item.get("yxzrs", ""),
                        "xqumc": item.get("xqumc", ""),
                        "fjxb_id": item.get("fjxb_id", "0"),
                        "selected": False,
                    })
                result["success"] = True
            except Exception as e:
                result["message"] = str(e)
        return result

    def _submit_select(self, kch_id: str, kcmc: str, jxb_ids: str,
                        dp: dict, sxbj: str = "0", qz: str = "1") -> dict:
        """统一的选课提交 API。"""
        result = {"success": False, "message": "", "flag": ""}
        data = {
            "jxb_ids": jxb_ids, "kch_id": kch_id, "kcmc": kcmc,
            "rwlx": dp.get("rwlx", "1"),
            "rlkz": dp.get("rlkz", "0"),
            "cdrlkz": dp.get("cdrlkz", "0"),
            "rlzlkz": dp.get("rlzlkz", "1"),
            "sxbj": sxbj, "xxkbj": "0", "qz": qz, "cxbj": "0",
            "xkkz_id": dp.get("xkkz_id", ""),
            "njdm_id": dp["njdm_id"], "zyh_id": dp["zyh_id"],
            "kklxdm": dp.get("kklxdm", "01"),
            "xklc": dp.get("xklc", "1"),
            "xkxnm": dp["xkxnm"], "xkxqm": dp["xkxqm"],
            "jcxx_id": "",
        }
        resp = self.session.post(
            f"{JWXT_PATH}/xsxk/zzxkyzbjk_xkBcZyZzxkYzb.html",
            params={"gnmkdm": "N253512"}, data=data, timeout=30,
        )
        if "json" in resp.headers.get("Content-Type", ""):
            body = resp.json()
            flag = body.get("flag", "")
            result["flag"] = flag
            if flag in ("1", "6", "3"):
                result["success"] = True
                result["message"] = {"1": "选课成功", "6": "选课成功",
                                      "3": "选课成功(免费学分达上限)"}.get(
                    flag, f"flag={flag}")
            elif "子教学班" in body.get("msg", ""):
                result["message"] = body.get("msg", "有子教学班未选")
            else:
                result["message"] = body.get("msg", f"选课失败 flag={flag}")
        else:
            result["message"] = "非 JSON 响应"
        return result

    def _select_course_fenliu(self, jxb_id: str, do_jxb_id: str,
                               kch_id: str, kcmc: str, jxbzls: str) -> dict:
        """多子班分流选课（后备方案，新流程走 _try_fenliu_seq 的组合提交）。"""
        result = {"success": False, "message": "", "flag": ""}
        try:
            dp = self._get_display_params()

            # ① 调 popup API 初始化 session 状态
            popup_data = {
                "jxb_id": jxb_id, "do_jxb_id": do_jxb_id,
                "jxbzls": jxbzls, "rwlx": dp.get("rwlx", "1"),
                "zcongbj": "0", "syqz": "100",
                "rlkz": dp.get("rlkz", "0"), "fxbj": "0",
                "cxbj": "0", "rlzlkz": dp.get("rlzlkz", "1"),
                "cdrlkz": dp.get("cdrlkz", "0"),
            }
            self.session.post(
                f"{JWXT_PATH}/xsxk/zzxkyzb_xkZyZzxkYzbZjxb.html",
                params={"gnmkdm": "N253512", "time": str(int(time.time()*1000))},
                data=popup_data, timeout=30,
            )

            # ② 从 popup HTML 提取 select_do_jxb（理论班）
            popup_html = self.session.post(
                f"{JWXT_PATH}/xsxk/zzxkyzb_xkZyZzxkYzbZjxb.html",
                params={"gnmkdm": "N253512", "time": str(int(time.time()*1000))},
                data=popup_data, timeout=30,
            )
            soup = BeautifulSoup(popup_html.text, "lxml")
            select_do_jxbs = []
            for inp in soup.find_all("input", attrs={"name": "select_do_jxb"}):
                v = inp.get("value", "")
                if v:
                    select_do_jxbs.append(v)
            if not select_do_jxbs:
                result["message"] = "未找到子班 do_jxb_id"
                return result

            # ③ 用标准选课 API 提交（jxb_ids=逗号拼接, sxbj=1, qz=0）
            combined = ",".join(select_do_jxbs)
            final_data = {
                "kcmc": kcmc, "kch_id": kch_id,
                "jxb_ids": combined, "rwlx": dp.get("rwlx", "1"),
                "rlkz": dp.get("rlkz", "0"), "cdrlkz": dp.get("cdrlkz", "0"),
                "rlzlkz": dp.get("rlzlkz", "1"), "sxbj": "1",
                "xxkbj": "0", "cxbj": "0",
                "xkkz_id": dp.get("xkkz_id", ""),
                "kklxdm": dp.get("kklxdm", "01"),
                "njdm_id": dp["njdm_id"], "zyh_id": dp["zyh_id"],
                "xklc": dp.get("xklc", "1"),
                "xkxnm": dp["xkxnm"], "xkxqm": dp["xkxqm"],
                "qz": "0", "jcxx_id": "",
            }

            resp2 = self.session.post(
                f"{JWXT_PATH}/xsxk/zzxkyzbjk_xkBcZyZzxkYzb.html",
                params={"gnmkdm": "N253512"}, data=final_data, timeout=30,
            )

            body = resp2.json()
            flag = body.get("flag", "")
            result["flag"] = flag
            if flag == "1":
                result["success"] = True
                result["message"] = "选课成功(分流)"
            else:
                result["message"] = body.get("msg", f"选课失败 flag={flag}")

        except Exception as e:
            result["message"] = f"分流异常: {e}"
        return result

    def drop_course(self, do_jxb_id: str, kch_id: str,
                    jxbzls: str = "1") -> dict:
        """退课: POST /xsxk/zzxkyzb_tuikBcZzxkYzb.html

        do_jxb_id: operation ID from expanded course detail
        kch_id:    hex course ID (PartDisplay format)
        """
        result = {"success": False, "message": "", "flag": ""}
        with self._lock:
            if not self._ensure_jwxt_session():
                result["message"] = "教务系统会话已失效，自动修复失败"
                return result
            try:
                dp = self._get_display_params()

                data = {
                    "kch_id": kch_id,
                    "jxb_ids": do_jxb_id,
                    "xkxnm": dp["xkxnm"],
                    "xkxqm": dp["xkxqm"],
                    "txbsfrl": dp.get("txbsfrl", "0"),
                }

                resp = self.session.post(
                    f"{JWXT_PATH}/xsxk/zzxkyzb_tuikBcZzxkYzb.html",
                    params={"gnmkdm": "N253512"}, data=data, timeout=30,
                )

                # 响应是 JSON-encoded 字符串: "1", "2", "3" 或错误消息
                body = resp.json() if resp.text.strip().startswith('"') else resp.text.strip()
                if body == "1":
                    result["success"] = True
                    result["message"] = "退课成功"
                    result["flag"] = "1"
                elif body == "2":
                    result["message"] = "退课失败：服务器繁忙"
                elif body == "3":
                    result["message"] = "退课失败：未知异常"
                elif isinstance(body, dict):
                    result["message"] = body.get("msg", f"退课失败: {body}")
                else:
                    result["message"] = f"退课失败: {str(body)[:100]}"
            except Exception as e:
                result["message"] = f"退课异常: {e}"
        return result

    def close(self):
        with self._lock:
            self.session.close()

"""
Flask Web 应用 - 教务系统批量登录管理
支持分步登录（手动验证码）、SSO 跳转教务系统、选课摘要
"""
import json
import os
import base64
from flask import Flask, render_template, request, jsonify, Response
from login_handler import CASLoginHandler
from snatch_manager import SnatchManager, SnatchConfig, SnatchTarget
from Crypto.Cipher import AES

app = Flask(__name__)
app.config["SECRET_KEY"] = "jwxt-qk-xt-secret-key-2024"

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
ACCOUNTS_FILE = os.path.join(DATA_DIR, "accounts.json")
LOGIN_STATE_FILE = os.path.join(DATA_DIR, "login_state.json")
ENC_KEY_FILE = os.path.join(DATA_DIR, ".enc_key")

# ── 密码加密 ──────────────────────────────────────────────

def _get_encryption_key() -> bytes:
    """获取/生成 32 字节 AES 密钥。密钥存储在 data/.enc_key（gitignored）。"""
    ensure_data_dir()
    if os.path.exists(ENC_KEY_FILE):
        key = open(ENC_KEY_FILE, "rb").read()
        if len(key) == 32:
            return key
    key = os.urandom(32)
    with open(ENC_KEY_FILE, "wb") as f:
        f.write(key)
    return key

def _encrypt_password(plain: str, key: bytes) -> str:
    """AES-GCM 加密密码，返回 base64(nonce + ciphertext + tag)。"""
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plain.encode("utf-8"))
    return base64.b64encode(nonce + ct + tag).decode("utf-8")

def _decrypt_password(encrypted: str, key: bytes) -> str:
    """解密 AES-GCM 加密的密码。"""
    raw = base64.b64decode(encrypted)
    nonce, ct, tag = raw[:12], raw[12:-16], raw[-16:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")

def _encrypt_accounts(accounts: list, key: bytes) -> list:
    """加密 accounts 中所有密码字段（只加密明文密码）。"""
    for acc in accounts:
        pwd = acc.get("password", "")
        if pwd and not pwd.startswith("$enc$"):
            acc["password"] = "$enc$" + _encrypt_password(pwd, key)
    return accounts

def _decrypt_accounts(accounts: list, key: bytes):
    """解密 accounts 中所有密码字段。"""
    for acc in accounts:
        pwd = acc.get("password", "")
        if pwd and pwd.startswith("$enc$"):
            try:
                acc["password"] = _decrypt_password(pwd[5:], key)
            except Exception:
                acc["password"] = ""
    return accounts

# 活跃的 handler 实例（按学号索引），保持会话状态
_active_handlers: dict[str, CASLoginHandler] = {}


def ensure_data_dir():
    os.makedirs(DATA_DIR, exist_ok=True)


def load_accounts() -> list:
    ensure_data_dir()
    if not os.path.exists(ACCOUNTS_FILE):
        return []
    try:
        with open(ACCOUNTS_FILE, "r", encoding="utf-8") as f:
            accounts = json.load(f)
        _decrypt_accounts(accounts, _get_encryption_key())
        return accounts
    except (json.JSONDecodeError, FileNotFoundError):
        return []


def save_accounts(accounts: list):
    ensure_data_dir()
    key = _get_encryption_key()
    _encrypt_accounts(accounts, key)
    with open(ACCOUNTS_FILE, "w", encoding="utf-8") as f:
        json.dump(accounts, f, ensure_ascii=False, indent=2)
    _decrypt_accounts(accounts, key)  # 恢复内存中的明文


def load_login_state() -> dict:
    ensure_data_dir()
    if not os.path.exists(LOGIN_STATE_FILE):
        return {}
    try:
        with open(LOGIN_STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        return {}


def save_login_state(state: dict):
    ensure_data_dir()
    with open(LOGIN_STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)


def get_or_create_handler(student_id: str, fresh: bool = False) -> CASLoginHandler:
    """获取或创建活跃 handler。fresh=True 时强制创建新 handler。"""
    if fresh:
        release_handler(student_id)
    if student_id not in _active_handlers:
        _active_handlers[student_id] = CASLoginHandler()
    return _active_handlers[student_id]


def release_handler(student_id: str):
    """释放 handler"""
    if student_id in _active_handlers:
        try:
            _active_handlers[student_id].close()
        except Exception:
            pass
        del _active_handlers[student_id]


# ================================================================
# 页面路由
# ================================================================

@app.route("/")
def index():
    return render_template("index.html")


# ================================================================
# 账号 CRUD
# ================================================================

@app.route("/api/accounts", methods=["GET"])
def get_accounts():
    accounts = load_accounts()
    login_state = load_login_state()
    for acc in accounts:
        sid = acc.get("student_id", "")
        st = login_state.get(sid, {})
        acc["login_status"] = st.get("success")  # None=未操作, True=成功, False=失败
        acc["login_message"] = st.get("message", "")
        acc["user_info"] = st.get("user_info")
        acc["jwxt_status"] = st.get("jwxt_status")  # None/True/False
        acc["xk_status"] = st.get("xk_status")
        acc["xk_summary"] = st.get("xk_summary")
    return jsonify({"accounts": accounts})


@app.route("/api/accounts", methods=["POST"])
def add_account():
    data = request.get_json()
    student_id = data.get("student_id", "").strip()
    password = data.get("password", "").strip()
    if not student_id or not password:
        return jsonify({"success": False, "message": "学号和密码不能为空"}), 400
    accounts = load_accounts()
    for acc in accounts:
        if acc["student_id"] == student_id:
            return jsonify({"success": False, "message": f"学号 {student_id} 已存在"}), 400
    accounts.append({"student_id": student_id, "password": password,
                     "nickname": data.get("nickname", "").strip()})
    save_accounts(accounts)
    return jsonify({"success": True, "message": f"账号 {student_id} 添加成功"})


@app.route("/api/accounts/<student_id>", methods=["DELETE"])
def delete_account(student_id):
    accounts = load_accounts()
    accounts = [a for a in accounts if a["student_id"] != student_id]
    save_accounts(accounts)
    login_state = load_login_state()
    if student_id in login_state:
        del login_state[student_id]
        save_login_state(login_state)
    release_handler(student_id)
    return jsonify({"success": True, "message": f"账号 {student_id} 已删除"})


# ================================================================
# 分步登录 API（支持手动输入验证码）
# ================================================================

@app.route("/api/accounts/<student_id>/login-phase1", methods=["POST"])
def login_phase1(student_id):
    """第一步：获取登录页面 + 验证码图片（base64）"""
    accounts = load_accounts()
    acc = next((a for a in accounts if a["student_id"] == student_id), None)
    if not acc:
        return jsonify({"success": False, "message": "账号不存在"}), 404

    handler = get_or_create_handler(student_id, fresh=True)
    result = handler.start_login_phase1()

    if result["success"]:
        # 保存中间状态
        login_state = load_login_state()
        login_state[student_id] = login_state.get(student_id, {})
        login_state[student_id]["phase1_form_data"] = result["form_data"]
        save_login_state(login_state)

    return jsonify({
        "success": result["success"],
        "message": result["message"],
        "captcha_image": result.get("captcha_image"),  # base64 png
        "form_data": result.get("form_data"),
    })


@app.route("/api/accounts/<student_id>/login-phase2", methods=["POST"])
def login_phase2(student_id):
    """第二步：提交验证码完成登录"""
    data = request.get_json() or {}
    captcha_code = data.get("captcha_code", "").strip()

    if not captcha_code:
        return jsonify({"success": False, "message": "请输入验证码"}), 400

    accounts = load_accounts()
    acc = next((a for a in accounts if a["student_id"] == student_id), None)
    if not acc:
        return jsonify({"success": False, "message": "账号不存在"}), 404

    handler = get_or_create_handler(student_id)

    try:
        result = handler.login_phase2_submit(acc["student_id"], acc["password"],
                                              captcha_code)

        login_state = load_login_state()
        st = login_state.get(student_id, {})
        st["success"] = result["success"]
        st["message"] = result["message"]
        st["cookies"] = result.get("cookies", {})
        st["fighter_auth_token"] = result.get("fighter_auth_token")
        st["user_info"] = result.get("user_info")
        st["st_ticket"] = result.get("st_ticket")
        st["steps"] = result.get("steps", [])
        login_state[student_id] = st
        save_login_state(login_state)

        return jsonify({
            "success": result["success"],
            "message": result["message"],
            "user_info": result.get("user_info"),
            "fighter_auth_token": result.get("fighter_auth_token"),
        })

    except Exception as e:
        return jsonify({"success": False, "message": f"登录异常: {e}"})


@app.route("/api/accounts/<student_id>/auto-login", methods=["POST"])
def auto_login(student_id):
    """自动登录（ddddocr 识别验证码）"""
    accounts = load_accounts()
    acc = next((a for a in accounts if a["student_id"] == student_id), None)
    if not acc:
        return jsonify({"success": False, "message": "账号不存在"}), 404

    handler = get_or_create_handler(student_id, fresh=True)

    try:
        result = handler.login(acc["student_id"], acc["password"])

        login_state = load_login_state()
        st = login_state.get(student_id, {})
        st["success"] = result["success"]
        st["message"] = result["message"]
        st["cookies"] = result.get("cookies", {})
        st["fighter_auth_token"] = result.get("fighter_auth_token")
        st["user_info"] = result.get("user_info")
        st["st_ticket"] = result.get("st_ticket")
        st["steps"] = result.get("steps", [])
        login_state[student_id] = st
        save_login_state(login_state)

        return jsonify({
            "success": result["success"],
            "message": result["message"],
            "user_info": result.get("user_info"),
        })
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}"})


# ================================================================
# SSO 跳转教务系统
# ================================================================

@app.route("/api/accounts/<student_id>/sso-jwxt", methods=["POST"])
def sso_jwxt(student_id):
    """SSO 跳转到教务系统"""
    handler = _active_handlers.get(student_id)
    if not handler:
        return jsonify({"success": False, "message": "请先登录"}), 400

    try:
        result = handler.goto_jwxt()

        login_state = load_login_state()
        st = login_state.get(student_id, {})
        st["jwxt_status"] = result["success"]
        st["jwxt_message"] = result["message"]
        st["jwxt_jsessionid"] = result.get("jwxt_jsessionid")
        login_state[student_id] = st
        save_login_state(login_state)

        return jsonify({
            "success": result["success"],
            "message": result["message"],
            "jwxt_jsessionid": result.get("jwxt_jsessionid"),
        })
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}"})


# ================================================================
# 选课页面
# ================================================================

@app.route("/api/accounts/<student_id>/goto-xk", methods=["POST"])
def goto_xk(student_id):
    """进入选课页面 — 加载参数 + 已选课程（不查选课列表）"""
    handler = _active_handlers.get(student_id)
    if not handler:
        return jsonify({"success": False, "message": "请先登录并 SSO"}), 400

    try:
        xk_result = handler.goto_course_selection()
        dp = handler._get_display_params()
        sel = handler.get_selected_courses()

        login_state = load_login_state()
        st = login_state.get(student_id, {})
        st["xk_status"] = xk_result["success"]
        st["xk_message"] = sel.get("message", "")
        st["xk_summary"] = {
            "selected_credits": str(sel.get("total_credits", "")),
            "selected_count": len(sel.get("courses", [])),
            "courses": sel.get("courses", []),
        }
        st["xk_params"] = dp
        login_state[student_id] = st
        save_login_state(login_state)

        return jsonify({
            "success": xk_result["success"],
            "message": "已进入选课页面",
            "round": dp.get("xklc", ""),
            "round_name": dp.get("xklcmc", ""),
            "xk_start": dp.get("xkkssj", ""),
            "xk_end": dp.get("xkjssj", ""),
            "is_in_xk_time": dp.get("isinxksj", "0") == "1",
            "selected_credits": str(sel.get("total_credits", "")),
            "max_credits": dp.get("bxqzgxkxf", ""),
            "selected_count": len(sel.get("courses", [])),
            "courses": sel.get("courses", []),
            "xk_params": dp,
        })
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}"})


@app.route("/api/accounts/<student_id>/refresh-selected", methods=["POST"])
def refresh_selected(student_id):
    """轻量刷新已选课程 — 仅调 ChoosedDisplay API，不重新加载页面"""
    handler = _active_handlers.get(student_id)
    if not handler:
        return jsonify({"success": False, "message": "请先登录并 SSO"}), 400

    try:
        sel = handler.get_selected_courses()
        if sel["success"]:
            login_state = load_login_state()
            st = login_state.get(student_id, {})
            st["xk_summary"] = {
                "selected_credits": str(sel.get("total_credits", "")),
                "selected_count": len(sel.get("courses", [])),
                "courses": sel.get("courses", []),
            }
            login_state[student_id] = st
            save_login_state(login_state)

        return jsonify({
            "success": sel["success"],
            "message": sel.get("message", ""),
            "selected_credits": str(sel.get("total_credits", "")),
            "selected_count": len(sel.get("courses", [])),
            "courses": sel.get("courses", []),
        })
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}"})


# ================================================================
# 一键全流程
# ================================================================

@app.route("/api/accounts/<student_id>/full-flow", methods=["POST"])
def full_flow(student_id):
    """一键执行：登录 → SSO → 选课摘要"""
    accounts = load_accounts()
    acc = next((a for a in accounts if a["student_id"] == student_id), None)
    if not acc:
        return jsonify({"success": False, "message": "账号不存在"}), 404

    handler = get_or_create_handler(student_id, fresh=True)
    steps = []

    try:
        # Step 1: 登录 (fresh handler)
        login_result = handler.login(acc["student_id"], acc["password"])
        steps.append({"step": "登录", "ok": login_result["success"]})
        if not login_result["success"]:
            return jsonify({"success": False, "message": login_result["message"], "steps": steps})

        # Step 2: SSO
        jwxt_result = handler.goto_jwxt()
        steps.append({"step": "SSO教务系统", "ok": jwxt_result["success"]})
        if not jwxt_result["success"]:
            return jsonify({"success": False, "message": jwxt_result["message"], "steps": steps})

        # Step 3: 进入选课页面 + 获取已选课程
        handler.goto_course_selection()
        dp = handler._get_display_params()
        sel = handler.get_selected_courses()
        steps.append({"step": "进入选课页面", "ok": True})

        # 保存状态
        login_state = load_login_state()
        login_state[student_id] = {
            "success": True,
            "message": "全流程完成",
            "user_info": login_result.get("user_info"),
            "fighter_auth_token": login_result.get("fighter_auth_token"),
            "jwxt_status": True,
            "xk_status": True,
            "xk_summary": {
                "selected_credits": str(sel.get("total_credits", "")),
                "selected_count": len(sel.get("courses", [])),
                "courses": sel.get("courses", []),
            },
            "xk_params": dp,
        }
        save_login_state(login_state)

        return jsonify({
            "success": True, "message": "全流程完成",
            "user_info": login_result.get("user_info"),
            "round": dp.get("xklc", ""),
            "round_name": dp.get("xklcmc", ""),
            "selected_credits": str(sel.get("total_credits", "")),
            "selected_count": len(sel.get("courses", [])),
            "courses": sel.get("courses", []),
            "steps": steps,
        })
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}", "steps": steps})


# ================================================================
# 选课相关查询
# ================================================================

@app.route("/api/accounts/<student_id>/xk-summary", methods=["GET"])
def get_xk_summary(student_id):
    """获取选课摘要"""
    login_state = load_login_state()
    st = login_state.get(student_id, {})
    summary = st.get("xk_summary", {})
    return jsonify({
        "success": st.get("xk_status", False),
        "semester": summary.get("semester", ""),
        "round": summary.get("round", ""),
        "round_name": summary.get("round_name", ""),
        "xk_start": summary.get("xk_start", ""),
        "xk_end": summary.get("xk_end", ""),
        "is_in_xk_time": summary.get("is_in_xk_time", False),
        "selected_credits": summary.get("selected_credits", ""),
        "max_credits": summary.get("max_credits", ""),
        "selected_count": summary.get("selected_count", 0),
        "xk_params": summary.get("xk_params", {}),
        "courses": summary.get("courses", []),
    })


# ================================================================
# 选课操作 API
# ================================================================

@app.route("/api/accounts/<student_id>/search-courses", methods=["POST"])
def search_courses(student_id):
    """搜索可选课程"""
    handler = _active_handlers.get(student_id)
    if not handler:
        return jsonify({"success": False, "message": "请先登录并 SSO"}), 400

    data = request.get_json() or {}
    try:
        result = handler.search_courses(
            kklxdm=data.get("kklxdm", "01"),
            kcgs_list=data.get("kcgs_list"),
            yl_list=data.get("yl_list"),
            jspage=data.get("jspage", 1000),
            kspage=data.get("kspage", 1),
            search_text=data.get("search_text", ""),
            rwlx=data.get("rwlx"),
            xkly=data.get("xkly"),
            bklx_id=data.get("bklx_id"),
            xkkz_id=data.get("xkkz_id"),
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}"})


@app.route("/api/accounts/<student_id>/expand-course", methods=["POST"])
def expand_course(student_id):
    """展开课程详情"""
    handler = _active_handlers.get(student_id)
    if not handler:
        return jsonify({"success": False, "message": "请先登录并 SSO"}), 400

    data = request.get_json() or {}
    try:
        result = handler.expand_course(
            kch_id=data.get("kch_id", ""),
            kklxdm=data.get("kklxdm", "01"),
            xkkz_id=data.get("xkkz_id", ""),
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}"})


@app.route("/api/accounts/<student_id>/select-course", methods=["POST"])
def select_course(student_id):
    """选课"""
    handler = _active_handlers.get(student_id)
    if not handler:
        return jsonify({"success": False, "message": "请先登录并 SSO"}), 400

    data = request.get_json() or {}
    try:
        result = handler.select_course(
            do_jxb_id=data.get("do_jxb_id", ""),
            kch_id=data.get("kch_id", ""),
            jxb_id=data.get("jxb_id", ""),
            kcmc=data.get("kcmc", ""),
            qz=data.get("qz", 1),
            jcxx_ids=data.get("jcxx_ids"),
            jxbzls=data.get("jxbzls", "1"),
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}"})


@app.route("/api/accounts/<student_id>/drop-course", methods=["POST"])
def drop_course(student_id):
    """退课"""
    handler = _active_handlers.get(student_id)
    if not handler:
        return jsonify({"success": False, "message": "请先登录并 SSO"}), 400

    data = request.get_json() or {}
    try:
        result = handler.drop_course(
            do_jxb_id=data.get("do_jxb_id", ""),
            kch_id=data.get("kch_id", ""),
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}"})


@app.route("/api/accounts/<student_id>/fenliu-popup", methods=["POST"])
def fenliu_popup(student_id):
    """获取分流传单子班列表"""
    handler = _active_handlers.get(student_id)
    if not handler:
        return jsonify({"success": False, "message": "请先登录并SSO"}), 400
    data = request.get_json() or {}
    try:
        result = handler.get_fenliu_sub_classes(
            kch_id=data.get("kch_id", ""),
            jxb_id=data.get("jxb_id", ""),
            do_jxb_id=data.get("do_jxb_id", ""),
            jxbzls=data.get("jxbzls", "2"),
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"success": False, "message": f"异常: {e}"})


# ================================================================
# 抢课 API
# ================================================================

_snatch_manager = SnatchManager()


def _handler_or_404(student_id) -> tuple[CASLoginHandler | None, any]:
    handler = _active_handlers.get(student_id)
    if not handler:
        return None, (jsonify({"success": False, "message": "请先登录并SSO"}), 400)
    return handler, None


@app.route("/api/accounts/<student_id>/snatch/start", methods=["POST"])
def snatch_start(student_id):
    """启动抢课任务"""
    handler, err = _handler_or_404(student_id)
    if err:
        return err

    data = request.get_json() or {}

    # 解析 target
    t = data.get("target", {})
    target = SnatchTarget(
        mode=int(t.get("mode", 1)),
        kcgs=t.get("kcgs", ""),
        min_credits=float(t.get("min_credits", 0)),
        kch=t.get("kch", ""),
        kcmc=t.get("kcmc", ""),
        search_text=t.get("search_text", ""),
    )

    config = SnatchConfig(
        target=target,
        interval=float(data.get("interval", 3.0)),
        max_duration=int(data.get("max_duration", 0)),
        rwlx=data.get("rwlx", "1"),
        xkly=data.get("xkly", "1"),
        kklxdm=data.get("kklxdm", "01"),
        bklx_id=data.get("bklx_id", "0"),
    )

    ok, msg = _snatch_manager.start_task(student_id, handler, config)
    if ok:
        return jsonify({"success": True, "task_id": msg})
    return jsonify({"success": False, "message": msg}), 400


@app.route("/api/accounts/<student_id>/snatch/stop", methods=["POST"])
def snatch_stop(student_id):
    """停止抢课任务（可传 task_id 停止指定任务，否则停止该学生全部）"""
    data = request.get_json(silent=True) or {}
    task_id = data.get("task_id", "")
    if task_id:
        ok = _snatch_manager.stop_task(task_id)
    else:
        count = _snatch_manager.stop_all(student_id)
        ok = count > 0
    return jsonify({"success": ok, "message": "已停止" if ok else "没有正在运行的任务"})


@app.route("/api/accounts/<student_id>/snatch/status", methods=["GET"])
def snatch_status(student_id):
    """获取抢课任务状态"""
    statuses = _snatch_manager.get_status(student_id=student_id)
    if not statuses:
        return jsonify({"state": "NONE", "message": "没有抢课任务"})
    return jsonify(statuses)


@app.route("/api/snatch/summary", methods=["GET"])
def snatch_summary():
    """获取所有抢课任务摘要"""
    return jsonify(_snatch_manager.get_summary())


# ================================================================
# 启动
# ================================================================

def main():
    import logging
    logging.basicConfig(
        level=logging.DEBUG if os.environ.get("JWXT_DEBUG") else logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    ensure_data_dir()
    debug_mode = os.environ.get("JWXT_DEBUG", "").lower() in ("1", "true", "yes")
    print("教务系统批量登录管理器")
    print(f"访问地址: http://127.0.0.1:5000  (debug={debug_mode})")
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)


if __name__ == "__main__":
    main()

"""
抢课管理器 — 多账号轮询选课

SnatchManager (单例) 管理所有 SnatchTask。
每个学生 = 1 个守护线程，串行轮询其所有 SnatchTarget。
"""

import json
import os
import threading
import time
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional

logger = logging.getLogger("jwxt.snatch")

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
TARGETS_FILE = os.path.join(DATA_DIR, "snatch_targets.json")


# ================================================================
# 数据结构
# ================================================================

@dataclass
class SnatchTarget:
    """单个目标条件"""
    mode: int = 1                    # 1=kcgs任意一门, 2=kcgs学分阈值, 3=自定义搜索

    # Mode 1 & 2
    kcgs: str = ""                   # 课程归属（如"美育""卫生健康系列"）

    # Mode 2 特有
    min_credits: float = 0.0         # 学分阈值

    # Mode 3 特有
    kch: str = ""                    # 课程号
    kcmc: str = ""                   # 课程名关键词
    search_text: str = ""            # 自由搜索文本

    def is_mode1(self) -> bool:
        return self.mode == 1 and bool(self.kcgs)

    def is_mode2(self) -> bool:
        return self.mode == 2 and self.min_credits > 0

    def is_mode3(self) -> bool:
        return self.mode == 3 and bool(self.kch or self.kcmc or self.search_text)

    def validate(self) -> str:
        if self.mode == 2 and self.min_credits <= 0:
            return "模式2需要学分阈值(min_credits>0)"
        return ""


@dataclass
class SnatchConfig:
    """抢课任务配置"""
    target: SnatchTarget = field(default_factory=SnatchTarget)
    interval: float = 3.0            # 每轮间隔(秒)
    max_duration: int = 0            # 最大时长(秒, 0=无限)
    rwlx: str = "1"
    xkly: str = "1"
    xkkz_id: str = ""
    kklxdm: str = "01"
    bklx_id: str = "0"

    def validate(self) -> str:
        return self.target.validate()


@dataclass
class TargetStatus:
    mode: int = 1
    kcgs: str = ""
    min_credits: float = 0.0
    kch: str = ""
    kcmc: str = ""
    search_text: str = ""

    state: str = "waiting"           # waiting / polling / done / error
    message: str = ""
    loop_count: int = 0
    current_credits: float = 0.0
    target_credits: float = 0.0
    last_result: Optional[dict] = None
    selected_course: Optional[dict] = None


@dataclass
class SnatchStatus:
    task_id: str = ""
    student_id: str = ""
    state: str = "INIT"              # INIT / RUNNING / COMPLETED / STOPPED / ERROR
    message: str = ""
    targets: list = field(default_factory=list)
    loop_count: int = 0
    start_time: Optional[str] = None
    last_check: Optional[str] = None
    errors: list = field(default_factory=list)


# ================================================================
# SnatchTask — 单个抢课任务（线程内执行）
# ================================================================

class SnatchTask:
    """每个学生一个 SnatchTask，在独立线程中运行。"""

    def __init__(self, task_id: str, student_id: str,
                 handler, config: SnatchConfig):
        self.task_id = task_id
        self.student_id = student_id
        self._handler = handler
        self._config = config
        self._target_done = False

        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        self._ts = TargetStatus(
            mode=config.target.mode,
            kcgs=config.target.kcgs,
            min_credits=config.target.min_credits,
            kch=config.target.kch,
            kcmc=config.target.kcmc,
            search_text=config.target.search_text,
        )

        self._status = SnatchStatus(
            task_id=task_id,
            student_id=student_id,
            state="INIT",
            targets=[self._ts],
        )

        self._start_time: Optional[float] = None
        self._selected_cache: set = set()  # 本轮已确认已选的 kch(课程号)，不做展开

    @property
    def status(self) -> SnatchStatus:
        return self._status

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._target_done = False
        self._selected_cache.clear()
        self._ts.state = "waiting"
        self._ts.message = ""
        self._ts.loop_count = 0
        self._status.state = "RUNNING"
        self._status.errors = []
        self._start_time = time.time()
        self._status.start_time = datetime.now().isoformat(timespec="seconds")

        self._thread = threading.Thread(
            target=self._run_loop, daemon=True,
            name=f"snatch-{self.student_id[:8]}"
        )
        self._thread.start()
        logger.info("抢课任务 %s 已启动 (学生=%s, mode=%d, kcgs=%s)",
                     self.task_id, self.student_id,
                     self._config.target.mode, self._config.target.kcgs)

    def stop(self):
        self._stop_event.set()
        self._status.state = "STOPPED"
        self._status.message = "用户手动停止"
        logger.info("抢课任务 %s 已停止", self.task_id)

    # ---- 内部 ----

    def _run_loop(self):
        try:
            while not self._stop_event.is_set():
                self._loop_once()

                if self._target_done:
                    self._status.state = "COMPLETED"
                    self._status.message = "目标已达成，自动停止"
                    logger.info("抢课任务 %s 达成目标，停止", self.task_id)
                    break

                # 超时检测
                if self._config.max_duration > 0:
                    elapsed = time.time() - self._start_time
                    if elapsed >= self._config.max_duration:
                        self._status.state = "COMPLETED"
                        self._status.message = f"已达最大抢课时长 ({self._config.max_duration}s)"
                        break

                self._stop_event.wait(self._config.interval)

        except Exception as e:
            self._status.state = "ERROR"
            self._status.message = f"异常: {e}"
            logger.error("抢课任务 %s 异常: %s", self.task_id, e, exc_info=True)

    def _loop_once(self):
        target = self._config.target

        with self._handler._lock:
            if not self._handler._ensure_jwxt_session():
                self._ts.message = "会话失效，等待重登"
                return

            # 确保 handler 使用当前配置的 kklxdm
            self._handler._kklxdm = self._config.kklxdm

            try:
                # 每次轮询从服务器刷新已选缓存，清除旧缓存影响
                self._refresh_cache()

                self._ts.loop_count += 1
                self._status.loop_count += 1
                self._status.last_check = datetime.now().isoformat(timespec="seconds")

                logger.debug("round=%d mode=%d kklxdm=%s kcgs=%s",
                             self._ts.loop_count, target.mode,
                             self._config.kklxdm, target.kcgs)

                if target.mode == 1:
                    self._try_mode1(target)
                elif target.mode == 2:
                    self._try_mode2(target)
                elif target.mode == 3:
                    self._try_mode3(target)

            except Exception as e:
                self._ts.state = "error"
                self._ts.message = str(e)
                err = f"轮询异常(mode={target.mode}): {e}"
                logger.warning("抢课 %s %s", self.task_id, err)
                self._status.errors.append(err)

    def _update_ts(self, **kwargs):
        """更新 target status 字段"""
        for k, v in kwargs.items():
            if hasattr(self._ts, k):
                setattr(self._ts, k, v)

    # ---- Mode 1: kcgs 任意一门 ----

    def _try_mode1(self, target: SnatchTarget):
        selected = self._handler.get_selected_courses()
        selected_list = selected.get("courses", [])

        kcgs_list = [target.kcgs] if target.kcgs else None
        courses = self._handler.search_courses(
            kklxdm=self._config.kklxdm,
            kcgs_list=kcgs_list,
            yl_list=["1"],
            kspage=1, jspage=1000,
            rwlx=self._config.rwlx,
            xkly=self._config.xkly,
            bklx_id=self._config.bklx_id,
            xkkz_id=self._config.xkkz_id,
        )
        course_list = courses.get("courses", [])
        if not course_list:
            self._update_ts(state="polling", message="暂无课程数据")
            return

        grabbed = 0
        for course in course_list:
            if self._stop_event.is_set():
                return
            cid = course.get("kch") or course.get("kch_id", "")
            if self._already_selected(course, selected_list):
                if cid:
                    self._selected_cache.add(cid)
                continue
            if cid and cid in self._selected_cache:
                continue
            # 不预先检查余量 — 展开后对教学班逐个判断 yxzrs < jxbrl

            result = self._try_select_course(course)
            if result and result.get("success"):
                grabbed += 1
                if cid:
                    self._selected_cache.add(cid)
                self._update_ts(
                    state="polling",
                    message=f"已选 {grabbed} 门: {course.get('kcmc','')}",
                    selected_course={
                        "kch_id": course.get("kch_id"),
                        "kcmc": course.get("kcmc"),
                        "jxbmc": course.get("jxbmc"),
                    },
                    last_result=result,
                )

        if grabbed:
            self._update_ts(state="polling",
                            message=f"本轮成功 {grabbed} 门, 继续轮询")
        else:
            self._update_ts(state="polling", message="暂无可选余量")

    # ---- Mode 2: 学分阈值（新选满足 min_credits 即可） ----

    def _try_mode2(self, target: SnatchTarget):
        selected = self._handler.get_selected_courses()
        selected_list = selected.get("courses", [])

        # 已有学分（仅供参考，pymy 达标使用新选学分）
        existing = self._sum_credits_by_kcgs(selected_list, target.kcgs)
        new_selected = 0.0
        self._update_ts(current_credits=existing + new_selected,
                        target_credits=target.min_credits)

        kwargs = dict(
            kklxdm=self._config.kklxdm,
            yl_list=["1"],
            kspage=1, jspage=1000,
            rwlx=self._config.rwlx,
            xkly=self._config.xkly,
            bklx_id=self._config.bklx_id,
            xkkz_id=self._config.xkkz_id,
        )
        if target.kcgs:
            kwargs["kcgs_list"] = [target.kcgs]
        courses = self._handler.search_courses(**kwargs)
        course_list = courses.get("courses", [])
        logger.info("mode2搜索: kklxdm=%s kcgs=%s 结果=%d门",
                    self._config.kklxdm, target.kcgs or "不限", len(course_list))
        if not course_list:
            self._update_ts(state="polling",
                            message=f"暂无课程数据 (已有{existing:.1f}学分)")
            return

        # 按学分降序排列(优先选学分大的)
        course_list.sort(key=lambda c: float(c.get("xf") or 0), reverse=True)

        for course in course_list:
            if self._stop_event.is_set():
                return
            cid = course.get("kch") or course.get("kch_id", "")
            if self._already_selected(course, selected_list):
                if cid:
                    self._selected_cache.add(cid)
                continue
            if cid and cid in self._selected_cache:
                continue

            result = self._try_select_course(course)
            if result and result.get("success"):
                xf = float(course.get("xf") or 0)
                new_selected += xf
                if cid:
                    self._selected_cache.add(cid)
                self._update_ts(
                    current_credits=existing + new_selected,
                    message=f"新选 {new_selected:.1f}/{target.min_credits} 学分, 已有 {existing:.1f}",
                    last_result=result,
                )
                if new_selected >= target.min_credits:
                    self._update_ts(state="done",
                                    message=f"新选 {new_selected:.1f} 学分, 已达目标")
                    self._target_done = True
                    return

        self._update_ts(
            state="polling",
            message=f"新选 {new_selected:.1f}/{target.min_credits} 学分, 暂无余量",
        )

    # ---- Mode 3: 自定义搜索 ----

    def _try_mode3(self, target: SnatchTarget):
        selected = self._handler.get_selected_courses()
        selected_list = selected.get("courses", [])

        search_text = target.search_text or target.kcmc or target.kch or ""
        courses = self._handler.search_courses(
            kklxdm=self._config.kklxdm,
            kcgs_list=None,
            yl_list=["1"],
            kspage=1, jspage=1000,
            search_text=search_text,
            rwlx=self._config.rwlx,
            xkly=self._config.xkly,
            bklx_id=self._config.bklx_id,
            xkkz_id=self._config.xkkz_id,
        )
        course_list = courses.get("courses", [])
        if not course_list:
            self._update_ts(state="polling", message="暂无匹配课程")
            return

        grabbed = 0
        for course in course_list:
            if self._stop_event.is_set():
                return
            if not self._match_course(course, target):
                continue
            cid = course.get("kch") or course.get("kch_id", "")
            if self._already_selected(course, selected_list):
                if cid:
                    self._selected_cache.add(cid)
                continue
            if cid and cid in self._selected_cache:
                continue
            # 不预先检查余量 — 展开后对教学班逐个判断 yxzrs < jxbrl

            result = self._try_select_course(course)
            if result and result.get("success"):
                grabbed += 1
                if cid:
                    self._selected_cache.add(cid)
                self._update_ts(
                    state="polling",
                    message=f"已选 {grabbed} 门: {course.get('kcmc','')}",
                    selected_course={
                        "kch_id": course.get("kch_id"),
                        "kcmc": course.get("kcmc"),
                        "jxbmc": course.get("jxbmc"),
                    },
                    last_result=result,
                )

        if grabbed:
            self._update_ts(state="polling",
                            message=f"本轮成功 {grabbed} 门, 继续轮询")
        else:
            self._update_ts(state="polling", message="暂无可选匹配课程")

    # ---- 选课执行 ----

    def _try_select_course(self, course: dict) -> Optional[dict]:
        """展开课程 → 判断 fenliu → 选课（验证后返回）"""
        kch_id = course.get("kch_id", "")
        kch = course.get("kch") or kch_id   # 课程号（短码，与已选列表对比用）
        kcmc = course.get("kcmc", "")
        jxbzls = int(course.get("jxbzls") or 1)

        # 展开课程获教学班详情
        expand = self._handler.expand_course(
            kch_id=kch_id,
            kklxdm=self._config.kklxdm,
            xkkz_id=self._config.xkkz_id,
        )
        if not expand.get("success") or not expand.get("details"):
            logger.info("展开失败或无详情: kch=%s kcmc=%s success=%s details=%d msg=%s",
                        kch, kcmc, expand.get("success"),
                        len(expand.get("details") or []),
                        expand.get("message", ""))
            return None

        details = expand["details"]

        # 分流: jxbzls>1 且 (details 条数 < jxbzls 或 存在 fjxb_id!="0" 父子关系)
        is_fenliu = jxbzls > 1 and (
            len(details) < jxbzls or
            any(d.get("fjxb_id", "0") != "0" for d in details)
        )
        if is_fenliu:
            logger.info("检测为分流课程: kch=%s kcmc=%s jxbzls=%d details=%d",
                        kch, kcmc, jxbzls, len(details))
            return self._try_fenliu_seq(kch, kch_id, kcmc, details, jxbzls)

        # 非分流: 遍历教学班, 选 yxzrs < jxbrl 的第一个
        logger.debug("非分流选课: kch=%s kcmc=%s jxbzls=%d details=%d",
                     kch, kcmc, jxbzls, len(details))
        for detail in details:
            if self._stop_event.is_set():
                return None
            enrolled = int(detail.get("yxzrs") or 0)
            capacity = int(detail.get("jxbrl") or 0)
            if enrolled >= capacity:
                continue
            do_jxb_id = detail.get("do_jxb_id", "")
            jxb_id = detail.get("jxb_id", "")
            logger.info("尝试选课(非分流): kch=%s jxb=%s yxzrs=%d jxbrl=%d",
                        kch, jxb_id, enrolled, capacity)
            # jxbzls="1": 单个教学班不走分流 popup
            result = self._handler.select_course(
                do_jxb_id=do_jxb_id, kch_id=kch_id,
                jxb_id=jxb_id, kcmc=kcmc, qz=1, jxbzls="1",
            )
            if result.get("success"):
                if self._verify_selected(kch):
                    logger.info("选课成功并验证通过: kch=%s kcmc=%s flag=%s msg=%s",
                                kch, kcmc, result.get("flag", ""),
                                result.get("message", ""))
                    return result
                logger.warning("选课返回成功但验证未通过: kch=%s kcmc=%s flag=%s msg=%s",
                               kch, kcmc, result.get("flag", ""),
                               result.get("message", ""))
                # 验证失败 → 尝试下一个教学班
            else:
                logger.info("选课失败: kch=%s kcmc=%s msg=%s",
                            kch, kcmc, result.get("message", ""))
        return None

    def _try_fenliu_seq(self, kch: str, kch_id: str, kcmc: str,
                        details: list, jxbzls: int) -> Optional[dict]:
        """分流课程：展开的 jxb_id=a → Display 子班 {b1,b2,...,bn} → 逐组合 a,bi 提交"""
        detail = details[0] if details else {}
        jxb_id = detail.get("jxb_id", "")
        do_jxb_id = detail.get("do_jxb_id", "")

        if not jxb_id or not do_jxb_id:
            logger.warning("分流 detail 缺少 jxb_id/do_jxb_id: kch=%s", kch)
            return None

        # 获取全量子班列表（Display API）
        subs = self._handler.get_fenliu_sub_classes(
            kch_id=kch_id, jxb_id=jxb_id,
            do_jxb_id=do_jxb_id, jxbzls=str(jxbzls),
        )
        if not subs.get("success") or not subs.get("sub_classes"):
            logger.warning("分流子班获取失败: kch=%s msg=%s",
                           kch, subs.get("message", "未知"))
            return None

        for sub in subs["sub_classes"]:
            if self._stop_event.is_set():
                return None
            sub_do_jxb = sub.get("do_jxb_id", "")
            if not sub_do_jxb:
                continue

            # jxb_ids = a,bi  (展开的 do_jxb_id + 子班 do_jxb_id，全为长 hash)
            combined = f"{do_jxb_id},{sub_do_jxb}"
            logger.info("尝试分流组合: jxb_ids=%s jxbmc=%s",
                        combined, sub.get("jxbmc", ""))

            result = self._handler.select_course(
                do_jxb_id=combined, kch_id=kch_id,
                jxb_id=jxb_id, kcmc=kcmc, qz=0, jxbzls="2",
            )

            if result.get("success"):
                msg = result.get("message", "")
                logger.info("分流组合成功: kch=%s jxbmc=%s msg=%s",
                            kch, sub.get("jxbmc", ""), msg)
                if self._verify_selected(kch):
                    return result
                logger.warning("分流组合验证未通过: kch=%s jxbmc=%s",
                               kch, sub.get("jxbmc", ""))
            else:
                logger.info("分流组合失败: kch=%s jxbmc=%s msg=%s",
                            kch, sub.get("jxbmc", ""),
                            result.get("message", ""))
        return None

    # ---- 辅助方法 ----

    def _refresh_cache(self):
        """从服务器刷新已选列表，重建 _selected_cache"""
        try:
            sel = self._handler.get_selected_courses()
            fresh = set()
            for c in sel.get("courses", []):
                cid = c.get("kch", "") or c.get("kch_id", "")
                if cid:
                    fresh.add(cid)
            self._selected_cache = fresh
        except Exception as e:
            logger.warning("刷新已选缓存失败: %s", e)

    def _verify_selected(self, kch: str) -> bool:
        """调用 get_selected_courses 验证某课程是否已确认选中"""
        try:
            sel = self._handler.get_selected_courses()
            for c in sel.get("courses", []):
                if c.get("kch") == kch:
                    return True
        except Exception:
            pass
        return False

    @staticmethod
    def _already_selected(course: dict, selected_list: list) -> bool:
        kch = course.get("kch", "") or course.get("kch_id", "")
        jxb = course.get("jxb_id", "")
        return any(
            s.get("kch", "") == kch and s.get("jxb_id", "") == jxb
            for s in selected_list
        )

    @staticmethod
    def _match_course(course: dict, target: SnatchTarget) -> bool:
        if target.kch:
            ckch = course.get("kch", "") or course.get("kch_id", "")
            if ckch == target.kch:
                return True
        if target.kcmc and target.kcmc in course.get("kcmc", ""):
            return True
        if target.search_text:
            text = " ".join(filter(None, [
                course.get("kch", ""), course.get("kcmc", ""),
                course.get("jxbmc", ""), course.get("jsxx", ""),
            ]))
            if target.search_text in text:
                return True
        return False

    @staticmethod
    def _sum_credits_by_kcgs(selected_courses: list, kcgs: str = "") -> float:
        total = 0.0
        for c in selected_courses:
            if not kcgs or c.get("kklxmc") == kcgs:
                total += float(c.get("xf") or 0)
        return total


# ================================================================
# SnatchManager — 单例，管理所有任务
# ================================================================

class SnatchManager:
    """管理所有抢课任务。单例。"""

    _instance = None
    _init_lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._init_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True
        self._tasks: dict[str, SnatchTask] = {}   # task_id → task
        self._lock = threading.RLock()

    def start_task(self, student_id: str, handler,
                   config: SnatchConfig) -> tuple[bool, str]:
        """启动抢课任务（允许同一学生多个并发任务）"""
        err = config.validate()
        if err:
            return False, err

        with self._lock:
            task_id = f"{student_id}_{len(self._tasks)}_{int(time.time())}"
            task = SnatchTask(task_id, student_id, handler, config)
            self._tasks[task_id] = task
            task.start()
            self._persist_targets()

        return True, task_id

    def stop_task(self, task_id: str) -> bool:
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return False
            task.stop()
        return True

    def stop_all(self, student_id: str = None) -> int:
        """停止指定学生或全部任务，返回停止数量"""
        count = 0
        with self._lock:
            for tid, task in list(self._tasks.items()):
                if student_id and task.student_id != student_id:
                    continue
                task.stop()
                count += 1
        return count

    def get_status(self, task_id: str = None, student_id: str = None):
        """获取任务状态"""
        with self._lock:
            if task_id:
                task = self._tasks.get(task_id)
                return self._status_to_dict(task.status) if task else None
            if student_id:
                return [
                    self._status_to_dict(t.status)
                    for t in self._tasks.values()
                    if t.student_id == student_id
                ]
            return [
                self._status_to_dict(t.status)
                for t in self._tasks.values()
            ]

    def get_summary(self) -> dict:
        with self._lock:
            all_tasks = list(self._tasks.values())
            total = len(all_tasks)
            running = sum(1 for t in all_tasks if t.status.state == "RUNNING")
            completed = sum(1 for t in all_tasks if t.status.state == "COMPLETED")
            return {
                "total": total,
                "running": running,
                "completed": completed,
            }

    def cleanup_completed(self, max_age: float = 3600):
        with self._lock:
            now = time.time()
            to_del = []
            for tid, task in self._tasks.items():
                if task.status.state in ("COMPLETED", "STOPPED", "ERROR"):
                    pass
            for tid in to_del:
                del self._tasks[tid]

    # ---- 持久化 ----

    def _persist_targets(self):
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            data = {}
            for tid, task in self._tasks.items():
                cfg = task._config
                data[tid] = {
                    "student_id": task.student_id,
                    "target": asdict(cfg.target),
                    "interval": cfg.interval,
                    "max_duration": cfg.max_duration,
                    "rwlx": cfg.rwlx,
                    "xkly": cfg.xkly,
                    "kklxdm": cfg.kklxdm,
                    "bklx_id": cfg.bklx_id,
                }
            with open(TARGETS_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning("持久化抢课目标失败: %s", e)

    def load_targets(self):
        try:
            if not os.path.exists(TARGETS_FILE):
                return {}
            with open(TARGETS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data
        except Exception as e:
            logger.warning("加载抢课目标失败: %s", e)
            return {}

    def clear_targets(self, student_id: str = None):
        with self._lock:
            if student_id:
                to_del = [tid for tid, t in self._tasks.items()
                          if t.student_id == student_id]
                for tid in to_del:
                    if tid in self._tasks:
                        self._tasks[tid].stop()
                        del self._tasks[tid]
            else:
                to_del = list(self._tasks.keys())
                for tid in to_del:
                    self._tasks[tid].stop()
                    del self._tasks[tid]
            try:
                if not student_id:
                    if os.path.exists(TARGETS_FILE):
                        os.remove(TARGETS_FILE)
                else:
                    self._persist_targets()
            except Exception:
                pass

    # ---- 辅助 ----

    @staticmethod
    def _status_to_dict(s: SnatchStatus) -> dict:
        return {
            "task_id": s.task_id,
            "student_id": s.student_id,
            "state": s.state,
            "message": s.message,
            "targets": [
                {
                    "mode": t.mode,
                    "kcgs": t.kcgs,
                    "min_credits": t.min_credits,
                    "kch": t.kch,
                    "kcmc": t.kcmc,
                    "search_text": t.search_text,
                    "state": t.state,
                    "message": t.message,
                    "loop_count": t.loop_count,
                    "current_credits": t.current_credits,
                    "target_credits": t.target_credits,
                    "last_result": t.last_result,
                    "selected_course": t.selected_course,
                }
                for t in s.targets
            ],
            "loop_count": s.loop_count,
            "start_time": s.start_time,
            "last_check": s.last_check,
            "errors": s.errors[-10:],
        }

# 教务系统批量登录与选课管理器

重庆师范大学教务系统协议登录 + 选课管理工具。通过 Python 协议模拟浏览器行为，支持批量账号、SSO、选课/退课。

## 快速开始

```bash
uv sync && uv run python main.py
# 浏览器访问 http://127.0.0.1:5000/
```

## 使用流程

| 步骤 | 操作 |
|------|------|
| 添加账号 | 点击「+ 添加」输入学号密码 |
| 登录 | 展开卡片 →「登录」→ 输入验证码 /「一键全流程」自动登录 |
| SSO 教务 | 登录后点「SSO教务」或自动完成 |
| 进入选课 | 点「进入选课」→ 自动弹出选课面板 |
| 搜索课程 | 选 Tab → 筛选条件 → 点击查询 |
| 展开详情 | 点「展开」看教师/时间/地点 |
| 选课 | 普通课直接点「选课」；分流课弹窗勾选后确定 |
| 退课 | 展开后点「退选」 |

## 架构

```
app.py              Flask 路由
login_handler.py    核心协议 (CAS/SSO/选课/退课)
templates/index.html 前端 SPA
data/               账号和状态持久化
```

### 核心 API 链路

```
POST /search-courses   → PartDisplay JSON (课程列表)
POST /expand-course    → JxbWithKch JSON (教学班)
POST /select-course    → xkBcZyZzxkYzb (选课)
POST /drop-course      → tuikBcZzxkYzb (退课)
POST /fenliu-popup     → 分流弹窗子班数据
```

### 跨域 SSO

```
CAS(csxrz) → CASTGC → jwxt SSO(sso/zllogin) → jwglxt JSESSIONID
```

## 抢课功能方案

### 设计

```
配置目标课程 → 轮询余量 → 余量>0 → 自动选课 → 通知
```

### 步骤

1. **`course_snatcher.py`** — 异步抢课引擎，循环查询 expand-course 检查余量，有余量立即调用 select-course
2. **后端路由** — `/api/accounts/<id>/snatch/start|stop|status`
3. **前端面板** — 抢课任务 Tab，显示监控课程/余量/状态，开始/停止按钮
4. **实时推送** — WebSocket 推送余量变化和抢课结果

### 注意事项

- 请求间隔 ≥2 秒，避免触发限流
- CASTGC 过期自动重登
- 抢课成功自动停止该任务
- 分流课程需预配置子班选择策略

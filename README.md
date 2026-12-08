# maitools 授权管理端

FastAPI + SQLite 后端，单页前端，Docker 部署。

## 部署

```bash
cd admin_server
# 修改 docker-compose.yml 中的 ADMIN_PASSWORD
docker compose up -d --build
# 或： docker build -t maitools-admin . && docker run -d -p 8000:8000 -v $PWD/data:/data -e ADMIN_PASSWORD=xxx maitools-admin
```

再用 Nginx / Caddy 把 `https://sdgb.maimaidx.top` 反代到 `127.0.0.1:8000`（客户端默认连接 HTTPS）。
Caddy 示例：

```
sdgb.maimaidx.top {
    reverse_proxy 127.0.0.1:8000
}
```

管理后台：`https://sdgb.maimaidx.top/admin`

## 角色与权限

| 角色 | 能力 |
|---|---|
| 超级管理员 | 管理全部账号；设置管理层的「可授权用户数 / 可提权人数」上限；修改续费提醒文案；查看全部日志 |
| 管理层（授权用户） | 在名下新增用户（受人数上限）；管理名下用户有效期/密码/备注；对直属普通用户提权（受提权上限，下级额度不能超过自己）；封禁/连锁封禁名下用户；授予的有效期不能超过自身 |
| 普通用户 | 只能登录客户端 |

- **连锁封禁**：封禁管理层时可选择同时封禁其名下整棵下级树，被封账号立即踢下线。
- 降权 / 删除管理层时，其下级自动移交给上一级。
- 客户端每 5 分钟心跳校验，被封禁/到期/删除会被强制退出；剩余 ≤3 天弹窗提醒续费。

## 客户端 API

- `POST /api/client/login` `{username,password,device}` → `{token,user:{username,role,expires_at,days_left},renew_message}`
- `GET /api/client/status`（`Authorization: Bearer <token>`）
- 失败返回 `{"detail":{"code":"invalid|banned|expired|unauthorized","message":...}}`

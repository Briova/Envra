# 自托管 Envra Relay 到 Cloudflare

Relay 需要名为 `DB` 的 D1 绑定。首次创建管理员还需要部署者预先设置 `ENVRA_BOOTSTRAP_TOKEN`，自托管模式从启动起就关闭公开注册。已经有管理员的工作区继续使用原来的账号登录，升级时无需重新初始化。

| 部署方式 | 适用场景 | 消息投递 |
| --- | --- | --- |
| Wrangler 和仓库中的自托管模板 | 日常使用，支持实时消息和定时清理 | `USER_HUB` 通过 WebSocket 实时投递消息 |
| Dashboard 单文件 | 已取得可信的 `envra-worker.js`，只用浏览器配置 | 未绑定 `USER_HUB` 时依赖客户端的 HTTP 同步 |

普通聊天内容和附件由客户端加密。管理员仍能看到成员、频道和投递元数据，以及用户主动提交的举报摘录和反馈。请限制管理员和 D1、R2 的访问范围。

升级 Relay 时请同步更新客户端。有人主动退群或通过旧接口被移除后，群内至少一台仍持有群密钥的新版设备需要上线同步，才能恢复发消息。旧版客户端发起的群密钥重建请求会收到 HTTP 409。升级不会自动追溯以前的退群记录。

## 方式一 · 使用 Wrangler

请在仓库根目录执行以下命令。macOS、Linux 和 Windows PowerShell 都可使用，Windows 如有脚本执行限制，可以用 `npm.cmd` 和 `npx.cmd`。本地测试使用 Node.js 22.13 或更高版本内置的 SQLite。

```sh
cd deploy/cloudflare
npm ci
npm run typecheck
npm test
npx wrangler login
npx wrangler d1 create envra-db --config wrangler.selfhosted.toml
```

在 `wrangler.selfhosted.toml` 中填写上一步返回的 `database_id`。确认 `name` 指向自己的 Worker，`ENVRA_MODE` 为 `self_hosted`。将要使用的域名写在文件顶层的 `routes`，也可以保留默认的 HTTPS 地址。部署和管理命令都要指定这份自托管配置。请在自己的部署副本里填写真实绑定，保留仓库模板中的占位值。

如需将附件存入 R2，先运行 `npx wrangler r2 bucket create envra-blobs --config wrangler.selfhosted.toml`，然后取消模板中 `[[r2_buckets]]` 及其两行配置的注释。没有 R2 时，附件会保存在 D1，推荐只用于小文件。

```sh
npx wrangler d1 migrations apply envra-db --remote --config wrangler.selfhosted.toml
npx wrangler deploy --config wrangler.selfhosted.toml
npx wrangler secret put ENVRA_BOOTSTRAP_TOKEN --config wrangler.selfhosted.toml
```

最后一条命令会提示输入一个值。请用密码管理器生成高强度随机令牌并保管好，避免写入仓库、命令行参数或网址。配置完成前，首次创建管理员的请求会返回 503。部署后按照下方「首次登录」完成设置。

## 方式二 · 单文件部署

1. 在 Cloudflare Dashboard 创建一个 D1 数据库，记下数据库名称。需要 R2 时同时创建一个私有存储桶。
2. 在 Workers & Pages 创建 Worker，使用代码编辑器粘贴可信的 `envra-worker.js` 并保存部署。仓库维护者可在 `deploy/cloudflare` 中执行 `npm ci` 和 `node build-single-file.mjs` 生成 `dist/envra-worker.js`。源码仓库默认不提交构建产物。
3. 在 Worker 设置中绑定 D1，将绑定名设为 `DB`。可选的 R2 绑定名为 `BLOBS_R2`。
4. 在 Worker 的变量与机密设置中添加类型为 **Secret** 的 `ENVRA_BOOTSTRAP_TOKEN`，值为部署者保存的高强度随机令牌。保存并部署变更。
5. 打开 Worker 的 `/admin`，首次访问时 Worker 会自动补齐数据库表。没有 Durable Object 绑定时，WebSocket 接口会返回 503。此时 Apple 客户端前台断连期间通常每 30 秒同步一次，实际延迟还取决于网络、切回前台和手动同步。

## 首次登录

1. 在可信 HTTPS 地址下打开 `/admin`，手动输入部署时设置的令牌，设置工作区名称、管理员用户名和密码。
2. 首位管理员创建成功后，初始化入口关闭。可以在 Worker 设置里删除该 Secret。旧版自动写入日志的未使用令牌不再有效，尚未初始化的旧工作区要先设置新的 Secret。
3. 在 **Members → + New Member** 创建成员，通过私密渠道交付临时密码。成员在客户端填写 Relay 的 HTTPS 地址，登录后修改密码。
4. 在 `/v1/server/info` 确认 `mode=self_hosted`、`has_admin=true`、`registration_enabled=false`。在 `/health` 确认 `has_db=true`。如使用 Wrangler 模板，还应看到 `has_ws=true`。用两个测试账号核对消息收发、离线补拉和附件下载。

## 备份、保留期和升级

- 升级前备份 D1 和已绑定的 R2，保留原来的 Worker 名称、数据库 ID、桶名及 Durable Object 迁移记录。更换代码时无需删除旧数据库。已绑定 R2 的部署必须保留原绑定才能读取先前的附件。
- [回退 Worker 版本](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/)不会恢复 D1 或 R2。按照[备份与回退步骤](self-hosting.md#worker-backups-and-rollback)暂停写入和定时清理，在独立的数据库与私有桶中做恢复演练。确认管理员登录、收发消息和旧附件下载正常后再切流，并核对备份之后产生的数据。
- 管理员可以通过 `PATCH /v1/admin/settings` 设置 `message_retention_days`。值为 0 时无限期保留，这是默认值。值为 1 至 3650 的整数时，清理任务会永久删除超过指定天数的应用消息密文，保留设备同步所需的 MLS 提交记录。这不会清理成员设备上的副本。附件清理单独使用 `blob_retention_days`。
- 自托管模板每小时运行一次清理任务。没有定时触发器时，访问 `/health` 或 `/healthz` 也会触发限频清理。单文件部署如需按时清理，请添加相应的 Cron 触发器。
- 更新 Worker 时重新运行本地检查，用同一份自托管配置部署，或用新构建的单文件替换 Worker 代码。客户端和服务端分开发版，升级 Relay 不会安装或更新用户设备上的应用。

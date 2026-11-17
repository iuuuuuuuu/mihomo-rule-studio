# mihomo-rule-studio

一套「mihomo 内核 + 网页面板 + 分流规则配置台」的开源组合，目标是让**分流规则变成可以在网页里改的东西**，而不是每次手动编辑 YAML。

- **面板**：基于官方镜像 `ghcr.io/metacubex/metacubexd-server`，内核与 UI 同容器，导入订阅 → 点激活即可用
- **配置台（本项目自研）**：`http://<host>:8081`，直接读写 mihomo profile 里标注好的「自定义分流」区块，支持加/改/删规则、一个域名勾多个国家自动合成兜底组、按域名测试命中哪条规则、按地区批量测速，并显示每条规则上次走的出口节点/延迟/时间
- **规则模板**：`config/template.yaml`，内置「付费优先 + 按国家自动选最快 + 规则集按应用分流」的分组结构，规则集远程引用 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)

## 快速开始

```bash
git clone https://github.com/iuuuuuuuu/mihomo-rule-studio.git mihomo-rule-studio
cd mihomo-rule-studio
cp .env.example .env
# 编辑 .env：至少把 PANEL_TOKEN 换成一串随机值
#   openssl rand -hex 16
docker compose up -d
```

然后：

| 地址 | 用途 |
|---|---|
| `http://<host>:8080` | 面板：导入订阅 / 配置模板 / 激活 |
| `http://<host>:8081` | 分流规则配置台 |

面板首次打开时需要填 API 地址与密钥：地址填 `http://<host>:9090`，密钥就是 `.env` 里的 `PANEL_TOKEN`。浏览器会记住。

## 目录结构

```
.
├─ docker-compose.yml       # mihomo + rule-ui 两个服务
├─ .env.example             # 所有可配置项
├─ config/template.yaml     # mihomo 配置模板（分组 + 规则）
├─ rule-ui/                 # 分流规则配置台（Python 标准库，无第三方依赖）
│  ├─ server.py
│  └─ Dockerfile
├─ deploy/rule-ui.service   # 不用 Docker 时用 systemd 跑配置台
└─ docs/                    # 部署 / 订阅 / 自定义分流 / 排障 / 给容器用代理
```

## 文档

- [01 部署](docs/01-部署.md)
- [02 订阅与激活](docs/02-订阅与激活.md)
- [03 自定义分流](docs/03-自定义分流.md)
- [04 排障](docs/04-排障.md)
- [05 给其它容器当代理](docs/05-给其它容器当代理.md)

## 设计取舍

- **规则集不打包**：所有域名清单都远程引用上游，跟着上游更新，仓库里只有「引用关系 + 分组策略」
- **配置台不碰订阅**：它只改 profile 里的自定义分流区块，订阅更新不会覆盖你的自定义规则
- **不用数据库**：配置台是单文件 Python，状态只有一个 profile id 的缓存文件
- **不启用 TUN**：容器不需要 `NET_ADMIN`，不做透明代理，只提供 HTTP/SOCKS 混合端口

## 许可

MIT，见 [LICENSE](LICENSE)。规则集内容版权归各上游仓库所有，本项目仅远程引用。

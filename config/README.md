# config/

- `template.yaml`：完整 mihomo 配置模板，包含 DNS、sniffer、CORS、订阅组、18 个策略组与分流规则
- 用法：在 metacubexd 面板里「导入」这个文件 → 点「激活」

需要改的地方在文件开头注释里列了，最关键是三处：

1. `proxy-providers` 的订阅链接
2. `secret`（要和 `.env` 的 `PANEL_TOKEN` 一致）
3. `external-controller-cors.allow-origins`（浏览器访问面板用的地址）

规则集来自 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)，远程引用，不随本仓库分发。
如果访问 raw.githubusercontent.com 慢，可以给 URL 加国内镜像前缀，例如：

```yaml
url: https://gh-proxy.com/https://raw.githubusercontent.com/blackmatrix7/...
```

镜像可用性自行判断，本项目不内置任何第三方加速服务。

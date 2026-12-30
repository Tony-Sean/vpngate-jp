# vpngate-jp

VPN Gate 日本和韩国公开节点的自动更新订阅。

- `japan.yaml` 保留原有日本订阅地址。
- `korea.yaml` 提供韩国节点订阅。
- GitHub Actions 每小时第 13 分和第 43 分运行一次。
- 节点先经过国家、信誉、TCP 测活和 OpenVPN 初始化验证，刷新失败时保留上一份有效输出。
- 新节点须完成 OpenVPN 初始化才能发布。已验证节点偶发失败可保留一次，连续失败暂时隐藏，重新验证成功后自动恢复。
- OpenVPN 使用无路由的 null 设备检查连接，不代表手机链路或隧道内 HTTP 访问必然成功。

手机或 Clash 客户端可分别订阅 `japan.yaml` 与 `korea.yaml`。两份输出来自 VPN Gate 志愿者节点，节点地址会随上游变化。
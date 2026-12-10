# Rosmontis iPad 版

支持 iPadOS 16.0 及以上。原始字符串、可选 BIP39 passphrase、计算进度和结果都在一个界面中。原始字符串输入时回显，继续后清除。passphrase 输入时回显，点击「生成」后清除。切到后台时清除屏幕上的结果。

结果页可分别复制助记词、EVM 地址和 Bitcoin 主网 zpub。复制内容只写入本机剪贴板，助记词在 60 秒后过期。

使用与桌面 SHA-3 版共用的派生代码。默认 Argon2d 参数是 4 GiB、256 轮、并行度 4。若 iPad 无法锁定对应的内存，应用会报告失败。要在两端复现结果，请输入同一原始字符串、同一 passphrase，并匹配界面显示的 Argon2d 内存 KiB、轮数与并行度。v1.4.0 的默认配置是 4 GiB、64 轮、并行度 8。更早的 SHA-3 默认配置是 8 GiB、32 轮、并行度 8。

## 在自己的 iPad 上运行

1. 打开完整的 Xcode，完成首次启动并在 Settings → Accounts 添加 Apple ID。
2. 从源码目录运行 `sh ios/open-xcode.sh`。需要 CMake 3.20 或以上。
3. 在 Xcode 的 `RosmontisPad` target 中打开 Signing & Capabilities，启用 Automatically manage signing，选择自己的 Team。若默认 Bundle Identifier 无法注册，使用 CMake 参数 `-DROSMONTIS_BUNDLE_ID=你的标识符` 重新生成项目。
4. 通过 USB 连接并信任 iPad，按 iPad 的提示打开开发者模式。在 Xcode 中选中 iPad，运行 `RosmontisPad`。

带 `resign` 字样的 IPA 是用于重新签名的真机包。临时 ad hoc 签名只校验文件完整性。直接安装到普通 iPad 还需要含该设备的描述文件和对应的 Apple Development 签名。

应用在锁页缓冲区内执行派生。UIKit 负责文本输入和渲染，界面对象的内部副本由系统管理。

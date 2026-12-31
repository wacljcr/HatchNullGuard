# HatchNullGuard

Muse from Meta（内部代号 Hatch，`com.facebook.hatch`）v21.0.0 在 iOS 16.6 + Encore-Lite 兼容层下的 `objc_retain` 空 isa 野指针闪退兜底补丁。

## 崩溃特征

```
EXC_BAD_ACCESS / SIGSEGV, KERN_INVALID_ADDRESS at 0x20
0  libobjc.A.dylib  objc_retain + 16
1  HatchApp         +0x8c4168  (objc_retainAutoreleasedReturnValue)
```

反汇编已确认崩溃二进制（UUID `4c4c44f5-5555-3144-a171-4ad3199a4eeb`）在 `0x8c415c` 调用 `objc_msgSend`，随后 `0x8c4164` 调用 `objc_retainAutoreleasedReturnValue` 时崩溃；用户复现路径为**切换账号**。属于 ARC retain 一个 isa 已被清零/损坏的对象，读取 `[isa + 0x20]` 触发段错误。

## 实现

仅注入 `com.facebook.hatch`；hook `objc_retain` / `objc_retainAutoreleasedReturnValue` / `objc_storeStrong`，在入口做一次极轻量 isa 预检（低 48 位 `< 0x1_0000_0000` 判非法），返回 NULL 并把「镜像+文件偏移」写入 `/var/tmp/HatchNullGuard.log`（最多 120 条）。

临时关闭：在 `/var/tmp` 创建空文件 `HatchNullGuard.disable`。

## 构建

GitHub Actions 自动使用 Theos + iPhoneOS14.5 SDK 编译 **arm64 + arm64e 双切片 FAT dylib**，`ldid -S` 逐切片签名后打包两个 deb：

- `iphoneos-arm64`：rootless（Dopamine / palera1n）
- `iphoneos-arm64e`：RootHide / relaxin 隐根

打包后由 `.github/scripts/verify.py` 做双切片与 modern ABI 校验，再发 GitHub Release。

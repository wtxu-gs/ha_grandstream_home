# Grandstream 家庭集成

[English](README.md) | [简体中文](README_zh.md)

一个功能丰富的 Home Assistant 自定义集成，提供对 Grandstream 设备的支持，包括 GDS 系列门禁设备、
GNS 系列 NAS 设备以及 GWN 系列网管交换机。此集成使您能够直接通过 Home Assistant 本地控制和监控您的 Grandstream 设备。

## 主要功能

### 设备支持

- **GDS372X/GDS373X/GSC356X**: 实时状态监控、通话状态检测、设备控制、门锁功能
- **GNS5004E/GNS5004R**: 存储监控、系统性能监控、温度检测、设备控制
- **GWN78XX 交换机**: 支持 PoE/非 PoE 网管交换机，具备端口控制、PoE 功率监控与固件更新

### 监控指标

- **GDS/GSC 设备**: 电话状态、可用账号、通话状态、振铃状态
- **GNS 设备**: CPU使用率、内存使用率、存储池状态、磁盘健康状态、网络流量、温度监控
- **GWN 交换机**: CPU/内存使用率、CPU/系统温度、运行时间、PoE 总/剩余功率、逐端口收发速率与链路速率

### 设备控制

- **重启设备**: 支持GDS/GSC、GNS 和 GWN 交换机设备重启
- **电源管理**: GNS设备睡眠、唤醒、关机功能
- **摄像头支持**: GDS/GSC设备RTSP流媒体和快照功能
- **门锁控制**: GDS/GSC设备门锁开关操作
- **GWN 交换机控制**: 端口启用/禁用、PoE 端口模式控制、PoE 电源循环与客户端封禁，
  通过开关、服务与固件更新实体实现

### 集成特性

- **实时更新**: 本地推送通知，即时设备状态变化
- **摄像头集成**: 支持兼容设备的 RTSP 流
- **设备操作**: 控制设备、自定义设备自动化和服务
- **自动发现**: 本地网络自动设备检测 (Zeroconf)，支持 GWN Controller 与 HTTPS 服务发现 GWN 交换机
- **重发现保护**: 发现 GWN 交换机通告了新 IP 时，先做 TCP 可达性检测，避免用不可达地址覆盖原本正常的连接
- **数字输入监控**: DI 端口状态（报警信号、开门信号、门状态信号、门铃呼叫信号）
- **事件实体**: 门禁、告警、按键和数字输入事件用于自动化

## 安装方法

### 方法一：Marketplace 安装（推荐，Home Assistant 2026.11 及以上）

自 Home Assistant 2026.11 起，原 HACS 已整合为系统内置的 **Marketplace**（市场），无需再单独安装 HACS。

1. 在 Home Assistant 中，进入 **设置 → Marketplace**（首次打开需阅读并接受社区内容风险提示）
2. 搜索 "Grandstream Home"，点击 **安装**
3. 按提示重启 Home Assistant
4. 重启后进入 **设置 → 设备与服务 → 添加集成**
5. 搜索 "Grandstream Home" 并按照设置向导操作

> - 之前通过 HACS 安装的集成会在首次打开 Marketplace 时自动迁移。
> - 如 GitHub 下载较慢，可在 Marketplace 右上角的「下载源（Download Source）」菜单中切换下载源。

### 方法二：HACS 安装

适用于低于 2026.11、没有内置 Marketplace 的旧版 Home Assistant，或仍使用独立 HACS 插件管理自定义集成的用户：

1. 如果尚未安装 [HACS](https://hacs.xyz/)，请先安装
2. 在 Home Assistant 中，转到 HACS → 集成
3. 点击 "+" 按钮并搜索 "Grandstream Home"
4. 点击 "下载" 并按照提示操作
5. 重启 Home Assistant
6. 在 Home Assistant 中，转到 设置 → 设备与服务 → 添加集成
7. 搜索 "Grandstream Home" 并按照设置向导操作

### 方法三：脚本安装

项目提供了两种安装脚本，支持自动检测和安装：

#### 使用完整安装脚本（install.sh）

```bash
# 自动检测 Home Assistant 配置目录
./install.sh

# 或指定配置目录
HA_CONFIG_DIR=/config ./install.sh

# 卸载集成
./install.sh --uninstall

# 查看帮助
./install.sh --help
```

#### 使用简化安装脚本（install-simple.sh）

```bash
# 需要手动指定 Home Assistant 配置目录
./install-simple.sh /config

# 或使用其他配置路径
./install-simple.sh ~/.homeassistant
```

**安装脚本特性：**

- 自动检测 Home Assistant 配置目录
- 备份现有安装
- 权限设置
- 安装验证
- 支持卸载功能

### 方法四：手动安装

1. 从 [发布页面](https://github.com/GrandstreamEngineering/grandstream_home/releases) 下载最新版本
2. 解压缩 zip 文件
3. 将 `grandstream_home` 文件夹复制到您的 `config/custom_components` 目录
4. 重启 Home Assistant
5. 在 Home Assistant 中，转到 设置 → 设备与服务 → 添加集成
6. 搜索 "Grandstream 家庭集成" 并按照设置向导操作

## 配置方法

### GDS 设备配置

1. 确保您的 GDS 设备与 Home Assistant 连接到同一网络
2. 在 GDS 设备上创建具有管理员权限的本地用户帐户
3. 默认用户名：`gdsha`
4. 设置过程中，提供：
   - 设备 IP 地址
   - 密码
   - 可选: 自定义端口
   - 可选: RTSP 流媒体配置 (摄像头功能)

### GNS NAS 配置

1. 确保您的 GNS 与 Home Assistant 连接到同一网络
2. 在 NAS Web 界面中启用本地 API 访问
3. 设置过程中，提供：
   - 设备 IP 地址
   - 用户名
   - 密码
   - 可选: 自定义端口

### GWN 交换机配置

1. 确保 GWN 交换机与 Home Assistant 在同一局域网，并已开启 Web 管理 HTTPS 服务
2. 默认用户名：`admin`（配置过程中也可输入自定义用户名）
3. 默认端口：`443`（HTTPS）；GWN 交换机无需配置 RTSP 和 Webhook，会自动跳过相关步骤
4. PoE 机型（型号以 `P` 结尾，如 GWN7802P）会自动创建 PoE 相关实体

### 自动发现 (Zeroconf)

集成支持自动发现功能：

- 自动识别 GDS372X、GNS 和 GWN 交换机（通过 `_device-info._tcp`、`_https._tcp` 和 `_gwn_controller._udp` 服务）
- 自动配置设备名称和端口；GWN 交换机默认使用 443 HTTPS 端口

### 手动配置方式

如果自动发现无法正常工作，可以手动配置设备：

1. 在 Home Assistant 中，转到 设置 → 设备与服务 → 添加集成
2. 搜索 "Grandstream 家庭集成"
3. 在配置界面选择 "手动配置"
4. 输入以下信息：
   - **设备类型**: 选择 GDS、GSC（均为门禁设备）、GNS 或 GWN78XX 交换机
   - **设备 IP 地址**: 设备在局域网中的 IP 地址
5. 点击 "提交" 进行下一步配置

## 实体和传感器

### GDS/GSC 设备传感器

- **电话状态**: 显示设备当前状态
  - `unknown` - 未知
  - `available` - 有可用账号
  - `unavailable` - 无可用账号
  - `busy` - 通话中
  - `preview` - 通话预览
  - `ringing` - 振铃

### 数字输入传感器 (GDS)

- **数字输入 1/2/3**: 反映各 DI 端口状态的二进制传感器，设备类别跟随端口配置的模式
  - 报警信号 → Problem / OK
  - 开门信号 → Open / Closed
  - 门状态信号 → Open / Closed
  - 门铃呼叫信号 → Detected / Clear

### 事件实体 (GDS)

设备事件通过聚合的事件实体上报，触发的事件体现在实体状态的 `event_type` 属性中。

- **门禁事件**: 开门或关门的方式，如 `rfid`、`pin`、`face`、`ble`、`http`
- **告警事件**: 设备告警，如 `tamper`、`door_close_timeout`、`hostage`
- **按键事件**: `doorbell`、`admin_key` 以及 `quick_key_1` … `quick_key_4`；GSC 设备上报 `call_key` 而非 `doorbell`
- **数字输入事件**: 各 DI 端口按其配置模式上报，如 `di_1_doorbell_active`

具体生成哪些实体取决于型号。GDS3722 没有门铃键、管理键和快捷键，仅提供门禁、告警和数字输入三个事件实体。

> 迁移说明：早期版本为每个按键单独创建一个实体，其 unique_id 以 `_doorbell`、`_admin_key` 或 `_quick_key_N` 结尾。这些实体已合入聚合的按键事件实体，引用过旧 entity_id 的自动化和面板需要相应更新。

> 说明：上述数字输入传感器、按键事件实体和数字输入设备触发器目前需要 GDS373X 固件支持；GDS372X/GSC356X 的固件支持计划在 2027 年版本提供。

### GNS 传感器

- **CPU 使用率**: 实时 CPU 使用率百分比
- **内存使用率**: 内存使用率百分比和总容量
- **存储池状态**: 存储池健康状态和使用率
- **磁盘健康**: 磁盘温度、健康状态和容量
- **网络流量**: 实时网络接收/发送速率
- **温度监控**: CPU 温度和系统温度
- **风扇状态**: 风扇运行状态和模式

### GWN 交换机传感器

- **系统传感器**: CPU 使用率、内存使用率、CPU 温度、系统温度和运行时长
- **设备状态**: `online`、`offline`、`auth_failed` 或 `account_locked`（表示交换机登录被锁定）
- **PoE 功率**: PoE 总消耗功率（W）与剩余功率（W）
- **端口传感器**: 各端口链路速率与收/发速率；启动后新上线的端口会自动补充创建

## 按钮控制

### GDS/GSC 设备按钮

- **重启设备**: 重启 GDS/GSC 设备

### GNS 设备按钮

- **重启设备**: 重启 GNS
- **睡眠设备**: 使 GNS 进入睡眠状态
- **唤醒设备**: 从睡眠状态唤醒 GNS
- **关闭设备**: 安全关闭 GNS

### GWN 交换机按钮

- **重启 (Restart)**: 重启交换机
- **PoE 软重启 (PoE Soft Reboot)**: 软重启 PoE 子系统（仅 PoE 机型）

## 开关控制（GWN 交换机）

- **端口启用**（`Port <name> Enable`）: 启用或禁用交换机端口
- **端口 PoE**（`Port <name> PoE`）: 控制端口 PoE 供电（仅 PoE 机型）
- **终端阻断开关**（`Blocked <MAC>`）: 在 设置 → 设备与服务 → Grandstream Home → 配置 选项中选择 MAC 地址后生成。开关为 ON 表示终端可正常联网，OFF 表示终端被阻断。

## 固件升级（GWN 交换机）

- **固件 (Firmware)** 更新实体：显示 GWN 交换机当前固件版本与可升级版本

## 门锁控制

### GDS/GSC 设备门锁

- **门锁 1**: 控制和监控门锁 1 的状态
- **门锁 2**: 控制和监控门锁 2 的状态
- **自动上锁**: 解锁后自动重新上锁（时间由设备控制）

## 摄像头支持

### GDS/GSC 摄像头功能

- **RTSP 流媒体**
- **快照功能**

## 服务

该集成提供以下服务：

### Grandstream 家庭服务

- `grandstream_home.unlock_door`: 解锁 GDS/GSC 设备的指定门锁
- `grandstream_home.reboot_device`: 重启 Grandstream 设备
- `grandstream_home.sleep_device`: 使 GNS 设备进入睡眠状态
- `grandstream_home.wake_device`: 唤醒睡眠中的 GNS 设备
- `grandstream_home.shutdown_device`: 关闭 GNS 设备
- `grandstream_home.reset_all_alarms`: 复位设备上的所有告警

### 摄像头功能（适用于GDS/GSC设备）

集成提供基于FFmpeg的RTSP流媒体支持，主要用于图像抓取和流媒体显示

## 故障排除

### 设备未找到

- 确保设备与 Home Assistant 在同一网络上
- 检查设备的本地 API 是否已启用
- 验证防火墙设置允许 Home Assistant 与设备之间的通信
- 尝试使用手动 IP 配置而不是发现

### 连接错误

- 验证正确的用户名和密码
- 检查设备上配置的自定义端口
- 开启调试模式查看设备日志以获取更具体的错误信息

## 更新日志

请参阅 [CHANGELOG.md](CHANGELOG.md) 了解详细的变更历史。

## 许可证

请参阅 [LICENSE](LICENSE) 文件了解详情。

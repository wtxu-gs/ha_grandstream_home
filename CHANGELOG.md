# CHANGELOG

## v1.0.3

### Added

- Support GWN78XX Switches: Zeroconf discovery via `_gwn_controller._udp` and HTTPS service names, dedicated `GWN Switch` setup type, and default `admin` account on HTTPS port 443 without RTSP or webhook configuration
- GWN Switch sensors for device status, CPU and memory usage, temperatures, uptime, total and remaining PoE power, and per-port link speed and receive/transmit rates
- GWN Switch switches for port enable/disable, per-port PoE control on PoE models, and per-client access blocking based on MAC addresses selected in the options flow
- GWN Switch buttons for restart and PoE soft reboot (PoE models), plus a firmware update entity
- Rediscovery guard for GWN Switch devices so an unreachable advertised IP does not replace a working connection
- Support GDS3722: one door relay, two digital inputs, no doorbell key, no admin key, no quick keys, no SIP calling, and no password, QR code or face recognition unlocking
- Door access and alarm event entities covering every access method and alert type reported by the device

### Changed

- Device capability detection resolves through `grandstream-home-api` (`resolve_device_features`), and digital input report parsing uses the library `parse_di_report`; minimum `grandstream-home-api` requirement is now 0.1.13
- Device conditions are supported via `device_condition.py` and the condition type mapping in `automation_patterns.py`
- The block client options flow uses `OptionsFlowWithReload` and the inherited `config_entry` property
- Filter out unsupported GSC models (such as GSC3630/GSC3640) from Zeroconf discovery, keeping only `GSC35xx` and `GSC_<MAC>` devices
- Ignore non-switch GWN devices (such as `GWN76xx` APs and GWN controllers like `GWN7670WM`) in Zeroconf discovery instead of opening the GDS auth form
- Label the manual switch option `GWN78XX` and describe GDS/GSC as access control devices and GNS as network storage in the field description
- Notifications reach the platforms through a single dispatcher signal per config entry instead of a global bus event
- Webhook payload parsing, the capability table and the protocol constants moved into the `grandstream-home-api` dependency. The floor is 0.1.11, the first release providing `resolve_device_features`.
- Device events are exposed through four aggregated event entities for door access, alarm, key press and digital input
- Device triggers are filtered through the capability table, so keys a model lacks are no longer offered
- Unsupported access methods are filtered out of the door access event entity and the device triggers, including SIP, PIN and Touch Pass. Touch Pass is reported as unsupported for every model until its firmware support is confirmed, so no device offers it.
- The label of the `door_close_timeout` alarm is corrected to Door Open Timeout Alarm / 开门超时报警, since the alert means the door stayed open too long. The identifier is unchanged, so existing automations keep working
- The event type labels shown in the automation editor follow the wording of the matching device trigger, so one opening method reads the same in both places

## v1.0.2

### Added

- Support GDS373X
- Digital input sensors for alarm input, open door signal, door state and doorbell call
- DI port state initialization from device snapshot at startup
- Key event entities (doorbell key, admin key, quick keys)
- Digital input device triggers with active/inactive/any direction

### Changed

- Hide legacy di_x alarm triggers, merge into digital input triggers
- Rename DI labels to Digital Input

> Note: The digital input sensors, key event entities and digital input device triggers above currently require GDS373X firmware support. GDS372X firmware support for these features is planned for the 2027 release.

## v1.0.1

### Added

- Complete door unlock/lock functionality for GDS devices
- Door lock entities for Door 1 and Door 2
- `grandstream_home.unlock_door` service
- Account sensor for monitoring device accounts
- Support for GSC356X devices
- Automatic door re-lock with configurable timing
- Three-step HMAC authentication for secure door operations

### Changed

### Fixed

## v1.0.0

### Added

- First version

### Changed

### Fixed

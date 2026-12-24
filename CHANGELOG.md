# CHANGELOG
## v1.0.3

### Added

- Support GDS3722: one door relay, two digital inputs, no doorbell key, no admin key, no quick keys, no SIP calling, and no password, QR code or face recognition unlocking
- Door access and alarm event entities covering every access method and alert type reported by the device

### Changed

- Notifications reach the platforms through a single dispatcher signal per config entry instead of a global bus event
- Webhook payload parsing, the capability table and the protocol constants moved into the `grandstream-home-api` dependency. The floor is 0.1.11, the first release providing `resolve_device_features`.
- Device events are exposed through four aggregated event entities for door access, alarm, key press and digital input
- Device triggers are filtered through the capability table, so keys a model lacks are no longer offered
- Unsupported access methods are filtered out of the door access event entity and the device triggers, including SIP, PIN and Touch Pass. Touch Pass is reported as unsupported for every model until its firmware support is confirmed, so no device offers it.
- The label of the `door_close_timeout` alarm is corrected to Door Open Timeout Alarm / 开门超时报警, since the alert means the door stayed open too long. The identifier is unchanged, so existing automations keep working
- The event type labels shown in the automation editor follow the wording of the matching device trigger, so one opening method reads the same in both places

### Removed

- Device conditions for GDS/GSC devices. Automations using them need to be rewritten as device triggers or as event entity listeners.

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

- Door unlock functionality
- Account sensor
- Support GSC356X

### Changed

### Fixed

## v1.0.0

### Added

- First version

### Changed

### Fixed

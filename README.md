# Grandstream Home Integration

[English](README.md) | [简体中文](README_zh.md)

A powerful Home Assistant custom integration that provides comprehensive support for Grandstream devices,
including GDS series door access devices, GNS series NAS devices and GWN series managed network switches.
This integration enables local control and monitoring of your Grandstream devices directly through Home Assistant.

## Key Features

### Device Support

- **GDS372X/GDS373X/GSC356X**: Real-time status monitoring, call status detection, device control, door lock functionality
- **GNS5004E/GNS5004R**: Storage monitoring, system performance monitoring, temperature detection, device control
- **GWN78XX Switches**: Managed PoE/non-PoE network switches with port control, PoE power monitoring and firmware update

### Monitoring Metrics

- **GDS/GSC Devices**: Phone status, available accounts, call status, ringing status
- **GNS Devices**: CPU usage, memory usage, storage pool status, disk health status, network traffic,
  temperature monitoring
- **GWN Switches**: CPU/memory usage, CPU/system temperature, uptime, PoE total/remaining power, per-port
  receive/transmit rate and link speed

### Device Control

- **Reboot Device**: Support for GDS/GSC, GNS and GWN Switch device reboot
- **Power Management**: GNS device sleep, wake, shutdown functions
- **Camera Support**: GDS/GSC device RTSP streaming and snapshot functionality
- **Door Lock Control**: GDS/GSC device door lock and unlock operations
- **GWN Switch Control**: Port enable/disable, PoE port mode control, PoE power cycling and blocked-client
  management via switches, services and a firmware update entity

### Integration Features

- **Real-time Updates**: Local push notifications for instant device status changes
- **Camera Integration**: RTSP stream support for compatible devices
- **Device Actions**: Control devices, custom device automations and services
- **Automatic Discovery**: Local network automatic device detection (Zeroconf), including GWN Controller and HTTPS service discovery for GWN switches
- **Rediscovery Safety**: When a discovered GWN Switch advertises a new IP, the new address is only adopted after a TCP reachability check so a working connection is not replaced by an unreachable one
- **Digital Input Monitoring**: DI port states for alarm input, open door signal, door sensor and
  doorbell call
- **Event Entities**: Door access, alarm, key press and digital input events for automations

## Installation Methods

### Method 1: Marketplace Installation (Recommended for Home Assistant 2026.11+)

Since Home Assistant 2026.11, HACS has been integrated into Home Assistant as the built-in **Marketplace** — you do not need to install HACS separately.

1. In Home Assistant, go to **Settings → Marketplace** (on first launch, review and accept the community content notice)
2. Search for "Grandstream Home" and click **Install**
3. Restart Home Assistant when prompted
4. In Home Assistant, go to **Settings → Devices & Services → Add Integration**
5. Search for "Grandstream Home" and follow the setup wizard

> - Integrations previously installed via HACS are migrated to Marketplace automatically on first launch.
> - If GitHub download is slow, you can switch the download source via **Download Source** in the top-right menu of Marketplace.

### Method 2: HACS Installation

For Home Assistant versions older than 2026.11 that do not have the built-in Marketplace, or if you still manage custom integrations with the standalone HACS plugin:

1. Install [HACS](https://hacs.xyz/) if you haven't already
2. In Home Assistant, go to HACS → Integrations
3. Click the "+" button and search for "Grandstream Home"
4. Click "Download" and follow the prompts
5. Restart Home Assistant
6. In Home Assistant, go to Settings → Devices & Services → Add Integration
7. Search for "Grandstream Home" and follow the setup wizard

### Method 3: Script Installation

The project provides two installation scripts that support automatic detection and installation:

#### Using Full Installation Script (install.sh)

```bash
# Automatically detect Home Assistant configuration directory
./install.sh

# Or specify configuration directory
HA_CONFIG_DIR=/config ./install.sh

# Uninstall integration
./install.sh --uninstall

# View help
./install.sh --help
```

#### Using Simplified Installation Script (install-simple.sh)

```bash
# Need to manually specify Home Assistant configuration directory
./install-simple.sh /config

# Or use other configuration path
./install-simple.sh ~/.homeassistant
```

**Installation Script Features:**

- Automatic detection of Home Assistant configuration directory
- Backup existing installation
- Permission settings
- Installation verification
- Support for uninstall functionality

### Method 4: Manual Installation

1. Download the latest release from the [Releases page](https://github.com/GrandstreamEngineering/grandstream_home/releases)
2. Extract the zip file
3. Copy the `grandstream_home` folder to your `config/custom_components` directory
4. Restart Home Assistant
5. In Home Assistant, go to Settings → Devices & Services → Add Integration
6. Search for "Grandstream Home Integration" and follow the setup wizard

## Configuration Methods

### GDS Device Configuration

1. Ensure your GDS device is connected to the same network as Home Assistant
2. Create a local user account on your GDS device with administrator privileges
3. Default username: `gdsha`
4. During setup, provide:
   - Device IP address
   - Password
   - Optional: Custom port
   - Optional: RTSP streaming configuration (camera functionality)

### GNS NAS Configuration

1. Ensure your GNS is connected to the same network as Home Assistant
2. Enable local API access in the NAS web interface
3. During setup, provide:
   - Device IP address
   - Username
   - Password
   - Optional: Custom port

### GWN Switch Configuration

1. Ensure your GWN Switch is connected to the same network as Home Assistant and its web management HTTPS service is enabled
2. Default username: `admin` (a custom username can be entered during setup)
3. Default port: `443` with HTTPS; RTSP and webhook setup are skipped for GWN switches
4. PoE entities are created automatically on PoE-capable models (models ending in `P`, such as GWN7802P)

### Automatic Discovery (Zeroconf)

The integration supports automatic discovery functionality:

- Automatically identifies GDS372X, GNS and GWN Switch devices (via `_device-info._tcp`, `_https._tcp` and `_gwn_controller._udp` services)
- Automatically configures device names and ports; GWN switches default to HTTPS port 443

### Manual Configuration Method

If automatic discovery doesn't work properly, you can manually configure devices:

1. In Home Assistant, go to Settings → Devices & Services → Add Integration
2. Search for "Grandstream Home Integration"
3. In the configuration interface, select "Manual Configuration"
4. Enter the following information:
   - **Device Type**: Select GDS, GSC (both are access control devices), GNS or GWN78XX Switch
   - **Device IP Address**: Device's IP address on the local network
5. Click "Submit" to proceed with the next configuration step

## Entities and Sensors

### GDS/GSC Device Sensors

- **Phone Status**: Displays current device status
  - `unknown` - Unknown
  - `available` - Available accounts present
  - `unavailable` - No available accounts
  - `busy` - Call in progress
  - `preview` - Call preview
  - `ringing` - Ringing

### Digital Input Sensors (GDS)

- **Digital Input 1/2/3**: Binary sensors reflecting each DI port state; the device class follows
  the port mode configured on the device
  - Alarm Signal → Problem / OK
  - Open Door Signal → Open / Closed
  - Door Status Signal → Open / Closed
  - Doorbell Call Signal → Detected / Clear

### Event Entities (GDS)

Device events are reported through aggregated entities; the event that fired is exposed as the
`event_type` attribute of the entity state.

- **Door Access**: how the door was opened or closed, e.g. `rfid`, `pin`, `face`, `ble`, `http`
- **Alarm**: device alerts, e.g. `tamper`, `door_close_timeout`, `hostage`
- **Key Press**: `doorbell`, `admin_key` and `quick_key_1` … `quick_key_4`; a GSC device reports
  `call_key` instead of `doorbell`
- **Digital Input**: each DI port in its configured mode, e.g. `di_1_doorbell_active`

Which entities are created depends on the model. A GDS3722 has no doorbell key, no admin key and
no quick keys, so it offers only the door access, alarm and digital input entities.

> Migration: earlier releases created one entity per key, with unique ids ending in `_doorbell`,
> `_admin_key` or `_quick_key_N`. Those are merged into the aggregated key press entity, so
> automations and dashboards referencing the old entity ids need to be updated.

> Note: The digital input sensors, key event entities and digital input device triggers described above currently require GDS373X firmware support. GDS372X/GSC356X firmware support for these features is planned for the 2027 release.

### GNS Sensors

- **CPU Usage**: Real-time CPU usage percentage
- **Memory Usage**: Memory usage percentage and total capacity
- **Storage Pool Status**: Storage pool health status and usage rate
- **Disk Health**: Disk temperature, health status and capacity
- **Network Traffic**: Real-time network receive/send rate
- **Temperature Monitoring**: CPU temperature and system temperature
- **Fan Status**: Fan operation status and mode

### GWN Switch Sensors

- **System Sensors**: CPU usage, memory usage, CPU temperature, system temperature and uptime
- **Device Status**: `online`, `offline`, `auth_failed` or `account_locked` (indicating login lock on the switch)
- **PoE Power**: Total consumption power and remaining power in watts
- **Per-Port Sensors**: Link speed and receive/transmit rates; ports that appear after startup are added automatically

## Button Controls

### GDS/GSC Device Buttons

- **Reboot Device**: Reboot GDS/GSC device

### GNS Device Buttons

- **Reboot Device**: Reboot GNS
- **Sleep Device**: Put GNS into sleep state
- **Wake Device**: Wake GNS from sleep state
- **Shutdown Device**: Safely shutdown GNS

### GWN Switch Buttons

- **Restart**: Reboot the switch
- **PoE Soft Reboot**: Soft-reboot the PoE subsystem (PoE-capable models only)

## Switch Controls (GWN Switch)

- **Port Enable** (`Port <name> Enable`): Enable or disable a switch port
- **Port PoE** (`Port <name> PoE`): Control PoE output on a port (PoE models only)
- **Blocked Clients** (`Blocked <MAC>`): Created for MAC addresses selected in Settings → Devices & Services → Grandstream Home → Configure. A switch is ON when the client has network access and OFF when the client is blocked.

## Firmware Update (GWN Switch)

- **Firmware**: Update entity showing the current and available firmware versions for GWN Switch devices

## Lock Controls

### GDS/GSC Device Locks

- **Door 1 Lock**: Control and monitor Door 1 lock status
- **Door 2 Lock**: Control and monitor Door 2 lock status
- **Auto-lock**: Automatic re-lock after unlock (timing controlled by device)

## Camera Support

### GDS/GSC Camera Functionality

- **RTSP Streaming**
- **Snapshot Functionality**

## Services

The integration provides the following services:

### Grandstream Home Services

- `grandstream_home.unlock_door`: Unlock a specific door on GDS/GSC devices
- `grandstream_home.reboot_device`: Reboot a Grandstream device
- `grandstream_home.sleep_device`: Put a GNS device to sleep
- `grandstream_home.wake_device`: Wake up a sleeping GNS device
- `grandstream_home.shutdown_device`: Shutdown a GNS device
- `grandstream_home.reset_all_alarms`: Reset all alarms on a device

### Camera Functionality (for GDS/GSC devices)

The integration provides FFmpeg-based RTSP streaming support, mainly for image capture and streaming display

## Troubleshooting

### Device Not Found

- Ensure the device is on the same network as Home Assistant
- Check if the device's local API is enabled
- Verify firewall settings allow communication between Home Assistant and the device
- Try manual IP configuration instead of discovery

### Connection Errors

- Verify the correct username and password
- Check for custom ports configured on the device
- Enable debug mode to view device logs for more specific error information

## Changelog

See the [CHANGELOG.md](CHANGELOG.md) for a detailed history of changes.

## License

Please see the [LICENSE](LICENSE) file for details.

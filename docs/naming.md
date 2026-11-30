# Naming a unit and connecting by name

This page covers what an FP2's names control, how to make Home Assistant
reach it by name rather than by IP address, and how to rename a unit that is
already in use. It's for anyone with more than one FP2, or one that moves
room.

## What the names set

| Setting | Sets |
|---------|------|
| `esphome: name:` (the node name) | The hostname the unit gives DHCP, its mDNS name, and the names of its API actions: `esphome.<node>_get_map_config` and `esphome.<node>_set_map_config`, with `_` for `-` |
| `esphome: friendly_name:` | The device name in Home Assistant, and so the start of every entity's display name |
| An entity's `name:` | The end of its display name, and its unique ID. Changing it makes a new entity |

Entity IDs are made once, when Home Assistant first sees an entity, from the
device name and the entity name. Renaming the device later doesn't change
them. On Home Assistant 2026 and newer, a device in an area can get the
area's name in front as well (`sensor.office_fp2_office_…`).

Pick the room before the first install. Renaming later takes the steps in
[Rename a unit](#rename-a-unit).

## Connect by name

Most routers register DHCP clients in local DNS, so the unit is reachable as
`<node>.<your domain>`. Use that name, not the IP address, which can change.

1. **ESPHome:** set the domain and the name ESPHome uploads to:

   ```yaml
   wifi:
     domain: .lan
     use_address: fp2-office.lan
   ```

2. **Home Assistant:** add the device with the ESPHome integration and give
   the name as the host. If it was added by IP address (or discovery added
   it), open **Settings → Devices & services → ESPHome**, then the entry's
   ⋮ menu → **Reconfigure**, and enter the name.

**Check it after a flash.** Home Assistant's ESPHome discovery replaces the
host with the IP address it saw when it spots the unit on DHCP or mDNS while
the unit is unavailable, for example during the reboot after an install.
While the unit is connected, discovery leaves the host alone. The host is
under `data.host` in the entry's diagnostics download. A DHCP reservation
keeps the address steady if it does get rewritten.

**Wait for the name to resolve first.** If Home Assistant or the ESPHome
Device Builder looks a name up before your router has registered it, the
Supervisor's DNS plugin can cache the failure for over 10 minutes. Check the
name against your router from another machine before you use it in Home
Assistant. A cached failure clears when the Supervisor's DNS plugin restarts
(`ha dns restart`).

## Rename a unit

Example: `fp2-bedroom` moved to the office and becomes `fp2-office`.

1. **Config:** change `name:` and `friendly_name:`. Leave `use_address:` on
   the old name for this one install:

   ```yaml
   esphome:
     name: fp2-office
     friendly_name: FP2 Office
   wifi:
     use_address: fp2-bedroom.lan   # the old name, for the rename install only
   ```

2. **Install** wirelessly. The unit reboots under the new hostname.
3. **Wait** until the new name resolves from your router (see above).
4. **Config:** set `use_address:` to the new name. The next install uses it;
   no install is needed for this alone.
5. **Home Assistant:** reconfigure the ESPHome entry with the new host
   ([Connect by name](#connect-by-name)). If the device stays unavailable,
   reload the entry.
6. **Map actions:** Home Assistant names the API actions from the device
   information it saved before the rename, and a reconnect doesn't rename an
   action that is otherwise unchanged. Reload the ESPHome entry once more
   after the device has connected under the new name; the actions then
   appear as `esphome.fp2_office_*`. The old names stay listed, unused, until
   Home Assistant restarts.
7. **Entity IDs:** the existing ones keep the old prefix. Rename each in its
   settings (**Entity ID**), or let the device rename dialog do it. Rename any
   new entity that picked up the area's name too.
8. **Card:** with the Aqara FP2 integration, nothing to do: the card asks it
   for the node name. If the card's config sets `service_prefix`, though,
   that wins: change it to the new node name (`fp2_office`), or remove it.
   With the old one the card can't load the map, and hides the pencil.
   Without the integration, set `service_prefix: fp2_office` on the map
   card. The card then guesses the actions from the device name, and with two
   or more FP2s it can't once the device name and node name disagree
   ([dashboard.md](dashboard.md#entity-discovery)).
9. **Dashboards and automations:** update every entity ID they use. Home
   Assistant doesn't do this for you.

The heat-map history follows the entity, not its ID, so it carries on
([home-assistant.md](home-assistant.md#heat-map-history)). Its entry title
can be changed from the entry's ⋮ menu → **Rename**.

### Zone names

A zone's entity names come from the YAML. Changing them creates new entities.
Home Assistant drops the old ones, and their history stays under the old IDs.
The label set in the card's editor is separate: it changes only what the map
shows. A saved grid survives a zone rename, because only a change to the YAML
grid or sensitivity replaces it.

### Keeping the node name

To change only what Home Assistant shows, change `friendly_name:` and install,
or rename the device in Home Assistant. Without the Aqara FP2 integration,
set the map card's `service_prefix` to the node name. Then rename the entity
IDs as in step 7.

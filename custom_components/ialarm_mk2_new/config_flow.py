"light.*":
  templates:
    icon: >
      if (state === 'unknown' || state === 'unavailable') return 'mdi:alert-outline';
      return 'mdi:lightbulb';

"binary_sensor.trap*":
#  custom_ui_state_card: state-card-custom-ui
#  device_class: opening
  show_last_changed: true
  templates:
    icon: >
      if (state === 'unknown' || state === 'unavailable') return 'mdi:alert-outline';

"binary_sensor.motion*":
#  custom_ui_state_card: state-card-custom-ui
#  device_class: motion
  show_last_changed: true
  templates:
    icon: >
      if (state === 'unknown' || state === 'unavailable') return 'mdi:alert-outline';
      return 'mdi:motion-sensor';

# "switch.light*":
# #  custom_ui_state_card: state-card-custom-ui
# #  device_class: light
# #  icon: mdi:lightbulb
#   templates:
#     icon: >
#       if (state === 'unknown' || state === 'unavailable') return 'mdi:alert-outline';
#       return 'mdi:lightbulb';

"switch.rollo*":
#  custom_ui_state_card: state-card-custom-ui
#  device_class: window
  templates:
    icon: >
      if (state === 'unknown' || state === 'unavailable') return 'mdi:alert-outline';
      return 'mdi:window-shutter';
      
"switch.kentrikos_nerou":
  templates:
    icon: >
      if (state === 'unknown' || state === 'unavailable') return 'mdi:alert-outline';
      return 'mdi:water';

"switch.siren":
  templates:
    icon: >
      if (state === 'unknown' || state === 'unavailable') return 'mdi:alert-outline';
      return 'mdi:alarm-light';


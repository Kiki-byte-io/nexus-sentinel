/**
 * Synthetic telemetry dataset for NEXUS//SENTINEL Lab 1.
 * All IP addresses are RFC 5737 documentation ranges; all figures are simulated.
 */
window.NEXUS_MOCK_DATA = Object.freeze({
  hours: Object.freeze([
    "00:00", "01:00", "02:00", "03:00", "04:00", "05:00",
    "06:00", "07:00", "08:00", "09:00", "10:00", "11:00",
    "12:00", "13:00", "14:00", "15:00", "16:00", "17:00",
    "18:00", "19:00", "20:00", "21:00", "22:00", "23:00"
  ]),
  success: Object.freeze([
    120, 95, 80, 72, 70, 110, 260, 540, 890, 1020, 980, 940,
    910, 960, 1005, 990, 970, 940, 820, 610, 450, 330, 240, 170
  ]),
  failed: Object.freeze([
    42, 38, 35, 31, 29, 33, 47, 61, 88, 120, 96, 84,
    79, 91, 140, 212, 186, 133, 97, 74, 66, 58, 51, 45
  ]),
  attackTypes: Object.freeze({
    "Brute force": 812,
    "Credential stuffing": 604,
    "Password spray": 371,
    "MFA fatigue": 149
  }),
  topIps: Object.freeze([
    Object.freeze(["203.0.113.42", 318]),
    Object.freeze(["198.51.100.17", 241]),
    Object.freeze(["192.0.2.88", 187]),
    Object.freeze(["203.0.113.9", 152]),
    Object.freeze(["198.51.100.203", 119])
  ])
});

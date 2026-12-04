// EEPROM-backed stand-in for the ESP32 NVS "Preferences" API (ESP8266 port).
// Implements only the calls this project uses: begin/end/clear/getString/putString/getBool/putBool.
// Layout: byte 0 = magic (0xA5), bytes 1..33 = ssid, bytes 34..98 = password,
//         byte 99 = verified flag (0xA1 = false, 0xA2 = true, other = unset).
#pragma once
#include <Arduino.h>
#include <EEPROM.h>

class Preferences {
public:
  bool begin(const char* ns, bool readOnly = false) {
    (void)ns;
    _readOnly = readOnly;
    _dirty = false;
    _ssid = "";
    _pass = "";
    _okState = 0;
    EEPROM.begin(128);
    if (EEPROM.read(0) == 0xA5) {
      char tmp[65];
      readStr(1, tmp, 33);
      _ssid = tmp;
      readStr(34, tmp, sizeof(tmp));
      _pass = tmp;
      uint8_t b = EEPROM.read(99);
      if (b == 0xA1 || b == 0xA2) _okState = b;
    }
    return true;
  }

  void end() {
    if (_dirty && !_readOnly) write();
    _dirty = false;
    EEPROM.end();
  }

  void clear() {
    if (_readOnly) return;
    _ssid = "";
    _pass = "";
    _okState = 0;
    _dirty = true;
  }

  String getString(const char* key, const char* def = "") {
    String k(key);
    if (k == "ssid") return _ssid;
    if (k == "pass") return _pass;
    return String(def);
  }

  void putString(const char* key, const String& value) {
    if (_readOnly) return;
    String k(key);
    if (k == "ssid") { _ssid = value; _dirty = true; }
    else if (k == "pass") { _pass = value; _dirty = true; }
  }

  bool getBool(const char* key, bool def = false) {
    if (strcmp(key, "ok") == 0 && (_okState == 0xA1 || _okState == 0xA2)) return _okState == 0xA2;
    return def;
  }

  void putBool(const char* key, bool value) {
    if (_readOnly) return;
    if (strcmp(key, "ok") == 0) { _okState = value ? 0xA2 : 0xA1; _dirty = true; }
  }

private:
  bool _readOnly = false;
  bool _dirty = false;
  uint8_t _okState = 0;
  String _ssid, _pass;

  void readStr(int addr, char* out, size_t n) {
    for (size_t i = 0; i < n - 1; i++) {
      uint8_t c = EEPROM.read(addr + i);
      if (!c) { out[i] = 0; return; }
      out[i] = (char)c;
    }
    out[n - 1] = 0;
  }

  void writeStr(int addr, const String& s, size_t n) {
    for (size_t i = 0; i < n - 1; i++) EEPROM.write(addr + i, i < s.length() ? (uint8_t)s[i] : 0);
    EEPROM.write(addr + n - 1, 0);
  }

  void write() {
    if (!_ssid.length() && !_pass.length() && !_okState) {
      EEPROM.write(0, 0);
    } else {
      EEPROM.write(0, 0xA5);
      writeStr(1, _ssid, 33);
      writeStr(34, _pass, 65);
      EEPROM.write(99, _okState);
    }
    EEPROM.commit();
  }
};

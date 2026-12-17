# 👁️ THEREAL — Network & Port Scanner

```
                    .-''''''''''-.
                 .-'   .------.   '-.
               .'    .'        '.    '.
              /    .'   ◉    ◉   '.    \
             |    /   .--------.   \    |
             |   |   (  THEREAL  )  |   |
              \   \   '--------'   /   /
               '.  '.            .'  .'
                 '-. '----------' .-'
                    '-.________.-'
        T H E R E A L   —   S E E S   E V E R Y T H I N G
```

**Network Scanner • Port Scanner • Full Recon • Advisor**

## ✨ Fitur

- 🎯 **Single Scan** — scan 1 target (IP, hostname, URL, CIDR)
- 📡 **Mass Scan** — scan banyak target dari file
- 📋 **Templates** — port profile dari `templates.json`
- 🛡️ **Remediation Advice** — saran penutupan celah
- ⚠️ **Public Target Guard** — konfirmasi sebelum scan IP publik
- 🔄 **Loop Menu** — tidak keluar sampai pilih Exit
- 📊 **JSON Report** — tersimpan di `reports/`

## 🚀 Instalasi

```bash
git clone https://github.com/USERNAME/thereal.git
cd thereal
python3 thereal.py
```

## 🎮 Cara Pakai

### Single Scan
```
1 → https://scanme.nmap.org → port → web → y
```

### Mass Scan
```bash
# targets_mass.txt
127.0.0.1
scanme.nmap.org
192.168.1.0/24
```
```
2 → targets_mass.txt → port → common → y
```

### Update Templates
```bash
python3 thereal.py --update-templates
```

## 📋 Template Format (`templates.json`)

```json
{
  "version": "1.0",
  "templates": {
    "web": {
      "desc": "Web server umum",
      "ports": [80, 443, 8080, 8443]
    },
    "full": {
      "desc": "All ports",
      "ports": "1-65535"
    }
  },
  "remediation": {
    "22": "SSH — key-based auth, disable password.",
    "445": "SMB — JANGAN ekspos internet!"
  }
}
```

- `ports` bisa **list** `[80,443]` atau **range** `"1-65535"`
- `remediation` opsional — saran per port

## ⚠️ Legal

Script ini untuk **audit jaringan sendiri** atau target yang **memberi izin tertulis**.
Scanning target tanpa izin = **ilegal** (UU ITE Indonesia, CFAA US, dll).

## 📜 License

MIT

# 🚀 Quick Start Guide
## AI-Powered Threat Intelligence Platform

**Team:** The Cyber Squad  
**Event:** Next Wave OpenAI Buildathon  
**Tech:** Google Gemini AI + Machine Learning

---

## ⚡ Super Quick Start (3 Steps)

### Step 1: Install Dependencies
```bash
pip install flask flask-cors google-generativeai scikit-learn numpy
```

### Step 2: Get FREE Gemini API Key (Optional)
1. Visit: https://makersuite.google.com/app/apikey
2. Click "Create API Key"
3. Copy your key
4. Create `.env` file:
```bash
GEMINI_API_KEY=your_key_here
```

**Note:** System works WITHOUT API key in simulation mode!

### Step 3: Run It!
```bash
python flask_server.py
```

**Dashboard:** http://localhost:5000

---

## 🎯 Test Attacks (For Demo)

### Test 1: SQL Injection ❌ (Will Block)
```bash
curl "http://localhost:5000/api/users?id=1' OR '1'='1"
```

### Test 2: XSS Attack ❌ (Will Block)
```bash
curl "http://localhost:5000/api/search?q=<script>alert('XSS')</script>"
```

### Test 3: Normal Request ✅ (Will Pass)
```bash
curl "http://localhost:5000/api/users?id=123"
```

---

## 📁 File Structure

```
PROJET2.0/
├── threat_platform.py          ✅ Core detection
├── gemini_threat_analyzer.py   ✅ AI analysis
├── flask_server.py             ✅ Web server
├── mongodb_storage.py          ⚪ Optional
├── requirements.txt            ✅ Dependencies
├── .env.example                ✅ Config template
└── QUICKSTART_GUIDE.md         ✅ This file
```

---

## 🎓 For Your Buildathon Demo

### 1. Show Dashboard
- Open http://localhost:5000
- Point out real-time stats
- Auto-refresh every 5 seconds

### 2. Live Attack Demo
```bash
# SQL Injection
curl "http://localhost:5000/api/users?id=1' UNION SELECT password FROM users--"
```
- Watch it get BLOCKED live!
- IP added to blocked list instantly
- Alert appears with AI analysis

### 3. Highlight Features
- ⚡ Real-time detection
- 🤖 AI-powered analysis (Gemini)
- 🛡️ Automated blocking
- 📊 Beautiful dashboard
- 🔍 Zero-day detection

---

## 🆘 Troubleshooting

### "ModuleNotFoundError: No module named 'flask'"
```bash
pip install flask
```

### "ModuleNotFoundError: No module named 'google.generativeai'"
```bash
pip install google-generativeai
```

### No threats showing?
That's normal! Run the test attacks above.

### Can't connect to MongoDB?
**Don't worry!** System works perfectly without MongoDB.

---

## 💡 Two Modes

### 1. Simulation Mode (No API Key Needed)
- ML-based detection ✅
- Simulated AI responses ✅
- Full dashboard ✅
- Perfect for demo!

### 2. Full AI Mode (With Gemini API Key)
- Everything from simulation mode ✅
- Real Gemini AI analysis ✅
- Enhanced threat explanations ✅
- Better recommendations ✅

---

## 🎉 You're Ready!

Your platform is now:
- 🛡️ Detecting threats in real-time
- 🤖 Using AI for deep analysis
- 📊 Showing live dashboard
- 🚫 Blocking attackers automatically

**Dashboard:** http://localhost:5000

Good luck with your buildathon! 🚀

---

**The Cyber Squad:**
1. Nomish Agarwal
2. Aarav
3. Tarun Kumar
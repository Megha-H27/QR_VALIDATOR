import os
import re
from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import cv2
import numpy as np
import sqlite3
import json
from datetime import datetime
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler

app = Flask(__name__)
app.secret_key = 'your-secret-key-change-in-production'

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg'}
UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

ml_model = None
scaler = None
label_encoder = None

TRAINED_DATA = [
    ("upi://pay?pa=snehakrishnapawar12@ybl&pn=SNEHA%20PAWAR", "UPI_SAFE"),
    ("upi://pay?pa=merchant@okaxis&pn=City%20Mart", "UPI_SAFE"),
    ("upi://pay?pa=shop@ibl&pn=Retail%20Store", "UPI_SAFE"),
    ("upi://pay?pa=rahul@okhdfcbank&pn=Rahul%20Sharma", "UPI_SAFE"),
    ("upi://pay?pa=amit@ybl&pn=Amit%20Kumar", "UPI_SAFE"),
    ("upi://pay?pa=pharmacy@axisb&pn=Health%20Pharmacy", "UPI_SAFE"),
    ("upi://pay?pa=restaurant@hdfcbank&pn=Tasty%20Foods", "UPI_SAFE"),
    ("upi://pay?pa=hotel@icici&pn=Grand%20Hotel", "UPI_SAFE"),
    ("upi://pay?pa=grocery@kotak&pn=Daily%20Needs", "UPI_SAFE"),
    ("upi://pay?pa=salon@sbi&pn=Style%20Salon", "UPI_SAFE"),
    ("upi://pay?pa=clinic@indusind&pn=Health%20Clinic", "UPI_SAFE"),
    ("upi://pay?pa=cafe@yesbank&pn=Coffee%20Corner", "UPI_SAFE"),
    ("upi://pay?pa=electronics@rbl&pn=Tech%20World", "UPI_SAFE"),
    ("upi://pay?pa=fashion@pnb&pn=Fashion%20Hub", "UPI_SAFE"),
    ("upi://pay?pa=gym@centralbank&pn=Fitness%20Gym", "UPI_SAFE"),
    ("upi://pay?pa=barodamp&pn=Bank%20Baroda", "UPI_SAFE"),
    ("upi://pay?pa=services@okhdfcbank&pn=Business%20Services", "UPI_SAFE"),
    ("upi://pay?pa=offer123@ybl&pn=Amazon%20Sale%20Offer", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=winprize@okaxis&pn=You%20Win%20Prize", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=cashback@phonepe&pn=Get%20Cashback", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=lottery@okhdfcbank&pn=Winner%20Lottery", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=freegift@ybl&pn=Free%20Gift%20Offer", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=urgentpayment@ibl&pn=Urgent%20Payment", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=verifyaccount@kotak&pn=Verify%20Account", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=accountblocked@axisb&pn=Account%20Blocked", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=discountsale@icici&pn=Discount%20Sale", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=flashsale@rbl&pn=Flash%20Sale%20Today", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=luckywinner@ybl&pn=Lucky%20Winner", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=claimprize@hdfcbank&pn=Claim%20Prize", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=kmart@okaxis&pn=Flipkart%20Kmart", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=amazongift@ybl&pn=Amazon%20Gift%20Card", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=googlereward@phonepe&pn=Google%20Reward", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=paytmwinner@paytm&pn=Paytm%20Winner", "UPI_SUSPICIOUS"),
    ("upi://pay?pa=randomfraud@fake123&pn=Fake%20Shop", "UPI_HIGH_RISK"),
    ("upi://pay?pa=scam123@xyz123&pn=Scam%20Payment", "UPI_HIGH_RISK"),
    ("upi://pay?pa=fakemerchant@notreal&pn=Fake%20Merchant", "UPI_HIGH_RISK"),
    ("upi://pay?pa=phishing@malicious&pn=Bank%20Verification", "UPI_HIGH_RISK"),
    ("upi://pay?pa=qrcode@pay123&pn=Pay%20Now", "UPI_HIGH_RISK"),

    ("WIFI:TPLink123;T:WPA;P:password123;;", "WIFI_SAFE"),
    ("WIFI:MyHome;T:WPA2;P:mypass;;", "WIFI_SAFE"),
    ("WIFI:OfficeNetwork;T:WPA;P:officepass;;", "WIFI_SAFE"),
    ("WIFI:HotelWiFi;T:WPA2;P:guest1234;;", "WIFI_SAFE"),
    ("WIFI:Starbucks;T:WPA;P:coffee123;;", "WIFI_SAFE"),
    ("WIFI:FreePublicWiFi;T:nopass;;", "WIFI_SAFE"),
    ("WIFI:AirportWiFi;T:nopass;;", "WIFI_SAFE"),

    ("https://google.com", "URL_SAFE"),
    ("https://microsoft.com/download", "URL_SAFE"),
    ("https://amazon.in/products", "URL_SAFE"),
    ("https://flipkart.com/item", "URL_SAFE"),
    ("https://paytm.in", "URL_SAFE"),
    ("https://icicibank.com", "URL_SAFE"),
    ("https://hdfcbank.com", "URL_SAFE"),
    ("https://github.com/project", "URL_SAFE"),
    ("https://stackoverflow.com", "URL_SAFE"),
    ("https://linkedin.com/in/user", "URL_SAFE"),
    ("https://netflix.com/watch", "URL_SAFE"),

    ("https://bit.ly/fakelink123", "URL_SUSPICIOUS"),
    ("http://tinyurl.com/scam123", "URL_SUSPICIOUS"),
    ("https://login-verify-secure.com", "URL_SUSPICIOUS"),
    ("https://update-account-now.com", "URL_SUSPICIOUS"),
    ("https://secure-bank-login.com", "URL_SUSPICIOUS"),
    ("http://suspicious123.xyz/scam", "URL_SUSPICIOUS"),
    ("https://t.co/xz123456", "URL_SUSPICIOUS"),
    ("http://goo.gl/malware123", "URL_SUSPICIOUS"),

    ("https://paypal-phishing.com/fake", "URL_HIGH_RISK"),
    ("http://bank-update-security.com", "URL_HIGH_RISK"),
    ("https://login-verify-account.com", "URL_HIGH_RISK"),
    ("http://malicious-site.xyz/phish", "URL_HIGH_RISK"),
    ("https://fake-bank-login.net", "URL_HIGH_RISK"),

    ("mailto:contact@legitcompany.com", "EMAIL_SAFE"),
    ("mailto:support@realcompany.com", "EMAIL_SAFE"),
    ("mailto:info@business.org", "EMAIL_SAFE"),

    ("mailto:winner@fake.com", "EMAIL_SUSPICIOUS"),
    ("mailto:prizeclaim@scam.com", "EMAIL_SUSPICIOUS"),

    ("tel:+919876543210", "APP_SAFE"),
    ("whatsapp://+919876543210", "APP_SAFE"),
    ("fb://page/123456", "APP_SAFE"),
    ("market://app/123456", "APP_SAFE"),

    ("tel:*#06#", "APP_SUSPICIOUS"),
    ("intent://suspicious#Intent", "APP_SUSPICIOUS"),

    ("Plain text content here", "TEXT_SAFE"),
    ("Hello, this is my contact number", "TEXT_SAFE"),
    ("https://example.com", "TEXT_SAFE"),

    ("You have won prize click link", "TEXT_SUSPICIOUS"),
    ("URGENT: Verify your account now", "TEXT_SUSPICIOUS"),
    ("FREE GIFT - click here now", "TEXT_SUSPICIOUS"),
]

SCAM_KEYWORDS = ['offer', 'win', 'reward', 'cashback', 'urgent', 'lottery', 'prize', 'free', 'gift', 'discount', 'sale', 'winner', 'congratulations', 'click', 'link', 'verify', 'account', 'blocked', 'expire', 'kmart', 'flipkart', 'amazon', 'google', 'paytm', 'myntra', 'ajio', 'snapdeal', 'ebay', 'claim', 'lucky', 'limited', 'hurry', 'congrats', 'exclusive']

LEGITIMATE_KEYWORDS = ['store', 'shop', 'mart', 'pharmacy', 'clinic', 'hospital', 'restaurant', 'hotel', 'cafe', 'bakery', 'salon', 'spa', 'gym', 'electronics', 'fashion', 'jewelry', 'services', 'solutions', 'enterprises', 'hospital', 'medical', 'dental', 'optical', 'electronics', 'furniture']

PERSONAL_NAMES = ['rahul', 'ramesh', 'suresh', 'priya', 'neha', 'amit', 'vijay', 'deepak', 'john', 'alex', 'raj', 'vikram', 'arun', 'kumar', 'singh', 'sharma', 'patel', 'gupta', 'jain', 'agarwal', 'malhotra', 'verma', 'anil', 'ajay']

VALID_HANDLES = ['okaxis', 'okhdfcbank', 'ybl', 'ibl', 'axisb', 'hdfcbank', 'icici', 'sbi', 'kotak', 'indusind', 'yesbank', 'idfc', 'rbl', 'federal', 'pnb', 'bob', 'canara', 'union', 'uco', 'bankofbaroda', 'centralbank', 'bandhan', 'cityunion', 'dbs', 'standardchartered', 'paytm', 'phonepe', 'gpay', 'amazonpay', 'airtel', 'jio', 'barodamp', 'fino', 'equitas', 'idbi', 'southindian', 'karur', 'vijaya', 'csb', 'bandhan', 'dcb']

KNOWN_SAFE_HANDLES = ['ybl', 'okaxis', 'okhdfcbank', 'paytm', 'phonepe', 'gpay', 'amazonpay', 'ibl', 'axisb', 'hdfcbank', 'barodamp', 'bankofbaroda']

def get_db_connection():
    conn = sqlite3.connect('users.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            qr_type TEXT NOT NULL,
            content TEXT NOT NULL,
            safety_status TEXT NOT NULL,
            analysis TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS reported_threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            qr_type TEXT NOT NULL,
            content TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            reason TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.commit()
    conn.close()

init_db()

def extract_features(content, qr_type):
    features = {
        'has_upi_id': 0,
        'has_payee_name': 0,
        'has_amount': 0,
        'has_transaction_ref': 0,
        'upi_id_length': 0,
        'payee_name_length': 0,
        'handle_is_valid': 0,
        'handle_is_known_safe': 0,
        'has_scam_keyword': 0,
        'has_legitimate_business': 0,
        'has_personal_name': 0,
        'name_is_suspicious_length': 0,
        'contains_numbers': 0,
        'has_url_in_qr': 0,
        'has_special_chars': 0,
        'upcase_ratio': 0,
        'digit_ratio': 0,
    }
    
    content_lower = content.lower()
    
    if qr_type == 'UPI/Payment':
        pa_match = re.search(r'pa=([^&]+)', content, re.IGNORECASE)
        pn_match = re.search(r'pn=([^&]+)', content, re.IGNORECASE)
        am_match = re.search(r'am=([^&]+)', content, re.IGNORECASE)
        tr_match = re.search(r'tr=([^&]+)', content, re.IGNORECASE)
        
        if pa_match:
            features['has_upi_id'] = 1
            upi_id = pa_match.group(1).replace('%40', '@')
            features['upi_id_length'] = len(upi_id)
            
            if '@' in upi_id:
                handle = upi_id.split('@')[-1].lower()
                features['handle_is_valid'] = 1 if handle in VALID_HANDLES else 0
                features['handle_is_known_safe'] = 1 if handle in KNOWN_SAFE_HANDLES else 0
        
        if pn_match:
            features['has_payee_name'] = 1
            payee_name = pn_match.group(1).replace('%20', ' ').replace('%26', '&')
            features['payee_name_length'] = len(payee_name)
            name_lower = payee_name.lower()
            
            for keyword in SCAM_KEYWORDS:
                if keyword in name_lower:
                    features['has_scam_keyword'] = 1
                    break
            
            for keyword in LEGITIMATE_KEYWORDS:
                if keyword in name_lower:
                    features['has_legitimate_business'] = 1
                    break
            
            for name in PERSONAL_NAMES:
                if name in name_lower:
                    features['has_personal_name'] = 1
                    break
            
            if len(payee_name) < 3 or len(payee_name) > 50:
                features['name_is_suspicious_length'] = 1
        
        if am_match:
            features['has_amount'] = 1
        
        if tr_match:
            features['has_transaction_ref'] = 1
        
        if 'http://' in content_lower or 'https://' in content_lower:
            features['has_url_in_qr'] = 1
        
        features['contains_numbers'] = 1 if any(c.isdigit() for c in content) else 0
        features['has_special_chars'] = 1 if any(c in content for c in '|{}<>[]') else 0
        
        if len(content) > 0:
            upcase_count = sum(1 for c in content if c.isupper())
            features['upcase_ratio'] = upcase_count / len(content)
            
            digit_count = sum(1 for c in content if c.isdigit())
            features['digit_ratio'] = digit_count / len(content)
    
    elif qr_type == 'URL':
        features['has_url_in_qr'] = 1
        features['contains_numbers'] = 1 if re.search(r'\d{5,}', content) else 0
        
        if len(content) > 0:
            upcase_count = sum(1 for c in content if c.isupper())
            features['upcase_ratio'] = upcase_count / len(content)
            digit_count = sum(1 for c in content if c.isdigit())
            features['digit_ratio'] = digit_count / len(content)
        
        suspicious_patterns = ['login', 'signin', 'verify', 'secure', 'bank', 'update', 'password', 'reset']
        for pattern in suspicious_patterns:
            if pattern in content.lower():
                features['has_scam_keyword'] = 1
                break
    
    return features

def train_ml_model():
    global ml_model, scaler, label_encoder
    
    X = []
    y = []
    
    for content, label in TRAINED_DATA:
        qr_type = classify_qr_type(content)
        features = extract_features(content, qr_type)
        feature_vector = [
            features['has_upi_id'],
            features['has_payee_name'],
            features['has_amount'],
            features['has_transaction_ref'],
            features['upi_id_length'],
            features['payee_name_length'],
            features['handle_is_valid'],
            features['handle_is_known_safe'],
            features['has_scam_keyword'],
            features['has_legitimate_business'],
            features['has_personal_name'],
            features['name_is_suspicious_length'],
            features['contains_numbers'],
            features['has_url_in_qr'],
            features['has_special_chars'],
            features['upcase_ratio'],
            features['digit_ratio'],
        ]
        X.append(feature_vector)
        y.append(label)
    
    if len(set(y)) < 2:
        return None, None, None
    
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    
    ml_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        min_samples_split=2,
        min_samples_leaf=1,
        random_state=42
    )
    ml_model.fit(X_scaled, y_encoded)
    
    return ml_model, scaler, label_encoder

def ml_predict(content, qr_type):
    global ml_model, scaler, label_encoder
    
    if qr_type != 'UPI/Payment':
        return None
    
    if ml_model is None:
        try:
            train_ml_model()
        except:
            return None
    
    if ml_model is None:
        return None
    
    features = extract_features(content, qr_type)
    feature_vector = np.array([[
        features['has_upi_id'],
        features['has_payee_name'],
        features['has_amount'],
        features['has_transaction_ref'],
        features['upi_id_length'],
        features['payee_name_length'],
        features['handle_is_valid'],
        features['handle_is_known_safe'],
        features['has_scam_keyword'],
        features['has_legitimate_business'],
        features['has_personal_name'],
        features['name_is_suspicious_length'],
        features['contains_numbers'],
        features['has_url_in_qr'],
        features['has_special_chars'],
        features['upcase_ratio'],
        features['digit_ratio'],
    ]])
    
    try:
        feature_vector_scaled = scaler.transform(feature_vector)
        prediction = ml_model.predict(feature_vector_scaled)
        return label_encoder.inverse_transform(prediction)[0]
    except:
        return None

class User(UserMixin):
    def __init__(self, id, username, email, password_hash):
        self.id = id
        self.username = username
        self.email = email
        self.password_hash = password_hash

@login_manager.user_loader
def load_user(user_id):
    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    conn.close()
    if user:
        return User(user['id'], user['username'], user['email'], user['password_hash'])
    return None

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def decode_qr(image_path):
    import cv2
    import numpy as np
    
    img = cv2.imread(image_path)
    if img is None:
        return None, "Failed to read image"
    
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    
    qr_detector = cv2.QRCodeDetector()
    
    # Try standard decode first
    try:
        qr_data, qr_bbox, straight_qrcode = qr_detector.detectAndDecode(gray)
        if qr_data and len(qr_data) > 0:
            return qr_data, None
    except:
        pass
    
    # Multiple preprocessing techniques
    techniques = [
        (" originalscaled", lambda: cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)),
        (" clahe", lambda: cv2.createCLAHE(clipLimit=3.0, tileGridSize=(8, 8)).apply(gray)),
        (" gaussianblur", lambda: cv2.GaussianBlur(gray, (5, 5), 0)),
        (" bilateral", lambda: cv2.bilateralFilter(gray, 9, 75, 75)),
        (" sharpen", lambda: cv2.filter2D(gray, -1, np.array([[-1,-1,-1],[-1,9,-1],[-1,-1,-1]]))),
        (" threshold", lambda: cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 11, 2)),
    ]
    
    for name, preprocessor in techniques:
        try:
            processed = preprocessor()
            qr_data, _, _ = qr_detector.detectAndDecode(processed)
            if qr_data and len(qr_data) > 0:
                return qr_data, None
        except:
            continue
    
    # Try zxingcpp if available
    try:
        import zxingcpp
        result = zxingcpp.read_barcode(gray)
        if result and result.valid:
            return result.text, None
    except:
        pass
    
    return None, "No valid QR code detected! Please upload a clear QR code image with good contrast."

def classify_qr_type(content):
    content = content.strip()
    
    if re.match(r'^https?://', content, re.IGNORECASE):
        return 'URL'
    
    if content.startswith('WIFI:'):
        return 'WiFi'
    
    if re.match(r'^(upi|epay|paytm|phonepe|gpay):/', content, re.IGNORECASE):
        return 'UPI/Payment'
    
    if content.startswith('mailto:') or re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', content):
        return 'Email'
    
    if content.startswith(('intent://', 'market://', 'fb://', 'whatsapp://', 'tel:')):
        return 'App Links'
    
    url_pattern = r'(bit\.ly|t\.co|goo\.gl|短|tinyurl|is\.gd|buff\.ly|ow\.ly)'
    if re.search(url_pattern, content, re.IGNORECASE):
        return 'Website QR'
    
    if content.replace(' ', '').replace('\n', '').isalnum():
        if len(content) < 1000:
            return 'Text'
    return 'Text'

def analyze_scam_risk(qr_type, content):
    result = {
        'qr_type': qr_type,
        'extracted_data': {},
        'score': 100,
        'risk_level': 'SAFE',
        'triggered_features': [],
        'phishing_risk': 'LOW',
        'malware_risk': 'LOW',
        'recommendation': 'Proceed to Pay'
    }
    
    phishing_score = 0
    malware_score = 0
    
    def deduct(points, reason, is_phishing=False, is_malware=False):
        if points > 0:
            result['triggered_features'].append(f"{reason} (-{points})")
            result['score'] = max(0, result['score'] - points)
            if is_phishing:
                nonlocal phishing_score
                phishing_score += points
            if is_malware:
                nonlocal malware_score
                malware_score += points
    
    # ========== 1. UPI/PAYMENT QR ==========
    if qr_type == 'UPI/Payment':
        # Extract parameters
        pa = re.search(r'pa=([^&]+)', content, re.I)
        pn = re.search(r'pn=([^&]+)', content, re.I)
        am = re.search(r'am=([^&]+)', content, re.I)
        
        result['extracted_data']['upi_id'] = pa.group(1).replace('%40', '@') if pa else None
        result['extracted_data']['payee_name'] = pn.group(1).replace('%20', ' ') if pn else None
        result['extracted_data']['amount'] = am.group(1) if am else None
        
        # Invalid UPI format (missing @)
        if pa and '@' not in pa.group(1):
            deduct(40, 'Invalid UPI format (missing @)', is_phishing=True)
        
        # URL embedded inside QR
        if 'http://' in content.lower() or 'https://' in content.lower():
            deduct(25, 'URL embedded inside QR', is_phishing=True)
        
        # Missing payee name
        if not pn or not pn.group(1).strip():
            deduct(25, 'Missing payee name (pn=)', is_phishing=True)
        
        # Name and UPI ID mismatch
        if pa and pn:
            handle = pa.group(1).split('@')[-1].lower() if '@' in pa.group(1) else ''
            name = result['extracted_data']['payee_name'].lower()
            business_words = ['shop', 'store', 'mart', 'clinic', 'hospital', 'restaurant', 'hotel', 'college', 'university', 'institute', 'academy', 'school']
            personal_names = ['rahul', 'amit', 'priya', 'neha', 'raj', 'vikram', 'anil', 'suresh']
            has_biz = any(b in name for b in business_words)
            has_pers = any(p in name for p in personal_names)
            # Safe handles = major UPI apps and bank handles
            safe_handles = ['ybl', 'okaxis', 'paytm', 'phonepe', 'gpay', 'amazonpay', 
                           'barodamp', 'barodampay', 'baroda', 'hdfcbank', 'icici', 'sbi', 
                           'kotak', 'axisb', 'yesbank', 'pnb', 'centralbank']
            if has_biz and handle and handle not in safe_handles:
                deduct(25, 'Name and UPI ID mismatch', is_phishing=True)
        
# Scam keywords
        scam_kw = ['offer', 'cashback', 'win', 'urgent', 'lottery', 'prize', 'free', 'gift', 'discount', 'winner', 'claim']
        for kw in scam_kw:
            if kw in content.lower():
                deduct(25, f'Scam keyword: "{kw}"', is_phishing=True)
                break
        
        # Course/education keywords - check for legitimate use
        edu_kw = ['course', 'college', 'school', 'university', 'fee', 'tution', 'education', 'admission']
        has_edu = any(kw in content.lower() for kw in edu_kw)
        
        # Random/complex UPI ID
        if pa:
            upi = pa.group(1)
            # Only flag if > 40 chars (most legitimate UPI IDs are shorter)
            if len(upi) > 40:
                deduct(15, 'Random/complex UPI ID')
        
        # Too many parameters - UPI QR codes can have legitimate extra parameters
        # Only flag if extremely excessive (like > 12 params)
        param_count = content.count('&')
        if param_count > 12:
            deduct(5, 'Too many parameters in QR')
    
    # ========== 2. URL QR ==========
    elif qr_type == 'URL':
        result['extracted_data']['url'] = content
        
        # HTTP instead of HTTPS
        if content.startswith('http://'):
            deduct(15, 'HTTP instead of HTTPS', is_phishing=True)
        
        # Suspicious TLD
        tlds = ['.xyz', '.tk', '.top', '.ml', '.cf', '.ga', '.gq', '.click', '.link', '.work']
        for t in tlds:
            if t in content.lower():
                deduct(25, f'Suspicious TLD: {t}', is_phishing=True)
                break
        
        # Shortened URL
        short = ['bit.ly', 'tinyurl', 't.co', 'goo.gl', 'is.gd', 'buff.ly']
        for s in short:
            if s in content.lower():
                deduct(20, f'Shortened URL: {s}', is_phishing=True, is_malware=True)
                break
        
        # Login/verify keywords
        keywords = ['login', 'verify', 'secure', 'signin', 'account', 'password', 'reset', 'update', 'confirm']
        for w in keywords:
            if w in content.lower():
                deduct(20, f'Login/verify keyword: "{w}"', is_phishing=True)
                break
        
        # Too many numbers in domain
        numbers = re.findall(r'\d+', content)
        if numbers and sum(len(n) for n in numbers) > 10:
            deduct(15, 'Too many numbers in domain', is_phishing=True)
        
        # No valid protocol
        if not content.startswith(('http://', 'https://')):
            deduct(30, 'No valid protocol', is_malware=True)
        
        # URL length > 75
        if len(content) > 75:
            deduct(15, 'URL length > 75')
        
        # Too many subdomains
        if content.count('.') > 4:
            deduct(20, 'Too many subdomains', is_phishing=True)
        
        # @ symbol in URL (phishing)
        if '@' in content and 'mailto:' not in content.lower():
            deduct(35, '@ symbol in URL', is_phishing=True)
        
        # IP address instead of domain
        if re.search(r'https?://\d+\.\d+\.\d+\.\d+', content):
            deduct(30, 'IP address instead of domain', is_malware=True)
        
        # Random domain pattern
        domain = re.search(r'https?://([^/]+)', content)
        if domain:
            d = domain.group(1)
            if len(d) > 30:
                deduct(15, 'Random domain pattern', is_phishing=True)
    
    # ========== 3. WiFi QR ==========
    elif qr_type == 'WiFi':
        ssid = re.search(r'S:([^;]+)', content)
        passwd = re.search(r'P:([^;]*);', content)
        auth = re.search(r'T:([^;]+)', content)
        
        result['extracted_data']['ssid'] = ssid.group(1) if ssid else None
        result['extracted_data']['password'] = passwd.group(1) if passwd else None
        result['extracted_data']['security'] = auth.group(1) if auth else None
        
        # Open network
        if 'nopass' in content.lower() or not passwd or not passwd.group(1):
            deduct(30, 'Open network (nopass)', is_malware=True)
        
        # WEP security
        if 'WEP' in content.upper():
            deduct(25, 'WEP security', is_malware=True)
        
        # WPA (not WPA2/WPA3)
        if ';WPA;' in content.upper() and 'WPA2' not in content.upper():
            deduct(10, 'WPA instead of WPA2/WPA3')
        
        # Suspicious SSID
        sus = ['free', 'public', 'airport', 'guest', 'hacker', 'fake']
        if ssid:
            for s in sus:
                if s in ssid.group(1).lower():
                    deduct(20, f'Suspicious SSID: "{s}"', is_malware=True)
                    break
        
        # Short password
        if passwd and len(passwd.group(1)) < 8:
            deduct(15, 'Short password (<8 chars)')
        
        # Empty password field
        if passwd and not passwd.group(1).strip():
            deduct(30, 'Empty password field', is_malware=True)
        
        # Weak/common password
        weak = ['123456', 'password', 'wifi', 'admin', '12345678', 'wifi123']
        if passwd and passwd.group(1).lower() in weak:
            deduct(15, 'Weak/common password', is_malware=True)
        
        # Invalid QR format
        if 'WIFI:' not in content.upper():
            deduct(20, 'Invalid WiFi QR format')
    
    # ========== 4. Email QR ==========
    elif qr_type == 'Email':
        mailto = re.search(r'mailto:([^?]+)', content)
        result['extracted_data']['email'] = mailto.group(1) if mailto else content
        
        disp = ['tempmail', '10minutemail', 'guerrillamail', 'mailinator', 'throwaway']
        for d in disp:
            if d in content.lower():
                deduct(25, f'Disposable email: {d}', is_phishing=True)
                break
    
    # ========== 5. App Links QR ==========
    elif qr_type == 'App Links':
        result['extracted_data']['action'] = content[:50]
        
        if 'intent://' in content.lower() and ';' in content:
            deduct(20, 'Complex intent URI', is_malware=True)
    
    # ========== 6. Text QR ==========
    elif qr_type == 'Text':
        result['extracted_data']['text'] = content[:100]
        
        scam = ['click here', 'win prize', 'urgent', 'verify account', 'free gift', 'lottery winner']
        for s in scam:
            if s in content.lower():
                deduct(20, f'Scam text keyword: "{s}"', is_phishing=True)
                break
    
    # ========== RISK CLASSIFICATION ==========
    # Classify phishing and malware risk
    if phishing_score >= 50:
        result['phishing_risk'] = 'HIGH'
    elif phishing_score >= 25:
        result['phishing_risk'] = 'MODERATE'
    else:
        result['phishing_risk'] = 'LOW'
    
    if malware_score >= 50:
        result['malware_risk'] = 'HIGH'
    elif malware_score >= 25:
        result['malware_risk'] = 'MODERATE'
    else:
        result['malware_risk'] = 'LOW'
    
    # 80-100: SAFE (green)
    # 50-79: SUSPICIOUS (yellow)
    # 0-49: FRAUD (red)
    if result['score'] >= 80:
        result['risk_level'] = 'SAFE'
        result['recommendation'] = 'Proceed to Pay'
    elif result['score'] >= 50:
        result['risk_level'] = 'SUSPICIOUS'
        result['recommendation'] = 'Verify Before Proceeding'
    else:
        result['risk_level'] = 'FRAUD'
        result['recommendation'] = 'Do Not Proceed'
    
    return result

@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('scan_page'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('scan_page'))
    
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip().lower()
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        
        if not username or not email or not password:
            flash('All fields are required', 'error')
            return render_template('register.html')
        
        if password != confirm_password:
            flash('Passwords do not match', 'error')
            return render_template('register.html')
        
        if len(password) < 6:
            flash('Password must be at least 6 characters', 'error')
            return render_template('register.html')
        
        conn = get_db_connection()
        try:
            password_hash = generate_password_hash(password)
            conn.execute('INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
                       (username, email, password_hash))
            conn.commit()
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username or email already exists', 'error')
        finally:
            conn.close()
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('scan_page'))
    
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ? OR email = ?', (username, username)).fetchone()
        conn.close()
        
        if user and check_password_hash(user['password_hash'], password):
            user_obj = User(user['id'], user['username'], user['email'], user['password_hash'])
            login_user(user_obj)
            next_page = request.args.get('next')
            return redirect(next_page or url_for('scan_page'))
        else:
            flash('Invalid username or password', 'error')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/report', methods=['POST'])
@login_required
def report_qr():
    content = request.form.get('content')
    qr_type = request.form.get('qr_type')
    risk_level = request.form.get('risk_level')
    reason = request.form.get('reason', '')
    
    conn = get_db_connection()
    conn.execute('''
        INSERT INTO reported_threats (user_id, qr_type, content, risk_level, reason)
        VALUES (?, ?, ?, ?, ?)
    ''', (current_user.id, qr_type, content, risk_level, reason))
    conn.commit()
    conn.close()
    
    flash('QR code reported successfully!', 'success')
    return redirect(url_for('reported_threats_page'))

@app.route('/reported-threats')
@login_required
def reported_threats_page():
    conn = get_db_connection()
    threats = conn.execute('''
        SELECT * FROM reported_threats 
        WHERE user_id = ? 
        ORDER BY created_at DESC
    ''', (current_user.id,)).fetchall()
    conn.close()
    return render_template('reported_threats.html', threats=threats)

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db_connection()
    scans = conn.execute('''
        SELECT * FROM scans 
        WHERE user_id = ? 
        ORDER BY created_at DESC 
        LIMIT 10
    ''', (current_user.id,)).fetchall()
    
    total_scans = len(scans) if scans else 0
    safe_scans = len([s for s in scans if s['safety_status'] == 'SAFE']) if scans else 0
    fraud_scans = len([s for s in scans if s['safety_status'] in ['FRAUD', 'DANGEROUS']]) if scans else 0
    
    conn.close()
    return render_template('dashboard.html', scans=scans, total_scans=total_scans, safe_scans=safe_scans, fraud_scans=fraud_scans)

@app.route('/scan')
@login_required
def scan_page():
    return render_template('scan.html')

@app.route('/history')
@login_required
def history_page():
    conn = get_db_connection()
    scans = conn.execute('''
        SELECT * FROM scans 
        WHERE user_id = ? 
        ORDER BY created_at DESC 
    ''', (current_user.id,)).fetchall()
    conn.close()
    return render_template('history.html', scans=scans)

@app.route('/reports')
@login_required
def reports_page():
    return redirect(url_for('reported_threats_page'))

@app.route('/settings')
@login_required
def settings_page():
    return render_template('settings.html')

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile_page():
    conn = get_db_connection()
    user = conn.execute('SELECT id, username, email, created_at FROM users WHERE id = ?', (current_user.id,)).fetchone()
    
    if request.method == 'POST':
        current_password = request.form.get('current_password')
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')
        
        db_user = conn.execute('SELECT password FROM users WHERE id = ?', (current_user.id,)).fetchone()
        
        if not check_password_hash(db_user['password'], current_password):
            flash('Current password is incorrect', 'error')
        elif len(new_password) < 6:
            flash('New password must be at least 6 characters', 'error')
        elif new_password != confirm_password:
            flash('New passwords do not match', 'error')
        else:
            hashed = generate_password_hash(new_password)
            conn.execute('UPDATE users SET password = ? WHERE id = ?', (hashed, current_user.id))
            conn.commit()
            flash('Password updated successfully', 'success')
        
        conn.close()
        return render_template('profile.html', user=user)
    
    conn.close()
    return render_template('profile.html', user=user)

@app.route('/scan', methods=['POST'])
@login_required
def scan():
    if 'qr_image' not in request.files or request.files['qr_image'].filename == '':
        flash('No file selected', 'error')
        return redirect(url_for('scan_page'))
    
    file = request.files['qr_image']
    
    if not allowed_file(file.filename):
        flash('Invalid file type. Please upload PNG, JPG, or JPEG.', 'error')
        return redirect(url_for('scan_page'))
    
    filename = secure_filename(f"{datetime.now().timestamp()}_{file.filename}")
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    file.save(filepath)
    
    content, error = decode_qr(filepath)
    
    if error:
        flash(error, 'error')
        return redirect(url_for('scan_page'))
    
    qr_type = classify_qr_type(content)
    analysis = analyze_scam_risk(qr_type, content)
    analysis['timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    conn = get_db_connection()
    cursor = conn.execute('''
        INSERT INTO scans (user_id, qr_type, content, safety_status, analysis)
        VALUES (?, ?, ?, ?, ?)
    ''', (current_user.id, qr_type, content, analysis['risk_level'], json.dumps(analysis)))
    conn.commit()
    scan_id = cursor.lastrowid
    conn.close()
    
    return render_template('scan.html', 
                         qr_type=qr_type, 
                         content=content, 
                         analysis=analysis,
                         scan_id=scan_id)

@app.route('/result/<int:scan_id>')
@app.route('/result')
@login_required
def result_page(scan_id=None):
    if scan_id:
        conn = get_db_connection()
        scan = conn.execute('SELECT * FROM scans WHERE id = ? AND user_id = ?', (scan_id, current_user.id)).fetchone()
        conn.close()
        
        if not scan:
            flash('Scan not found', 'error')
            return redirect(url_for('scan_page'))
        
        import json
        analysis = json.loads(scan['analysis'])
        
        return render_template('result.html',
                             qr_type=scan['qr_type'],
                             content=scan['content'],
                             analysis=analysis,
                             scan_id=scan_id)
    
    return redirect(url_for('scan_page'))

if __name__ == '__main__':
    try:
        train_ml_model()
        print("ML Model trained successfully")
    except Exception as e:
        print(f"ML Model training failed: {e}")
    app.run(debug=True, host='0.0.0.0', port=5000)
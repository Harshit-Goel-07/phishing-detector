"""
Production-Ready Phishing Detection System
==========================================
Hybrid approach combining rule-based and ML-based classification
Handles edge cases, validation, and real-world scenarios
"""

import re
import json
import logging
from urllib.parse import urlparse, parse_qs
from typing import Dict, Tuple, List, Optional
from dataclasses import dataclass
from enum import Enum
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, confusion_matrix, classification_report,
    roc_auc_score, roc_curve, precision_recall_curve, f1_score
)
import matplotlib.pyplot as plt
import seaborn as sns

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('phishing_detection.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class PhishingRisk(Enum):
    """Risk levels for phishing detection"""
    SAFE = 0
    LOW_RISK = 1
    MEDIUM_RISK = 2
    HIGH_RISK = 3


@dataclass
class URLFeatures:
    """Container for extracted URL features"""
    url: str
    length: int
    https_present: bool
    http_present: bool
    special_chars_count: int
    dots_count: int
    dashes_count: int
    underscores_count: int
    subdomain_count: int
    port_present: bool
    params_count: int
    fragments_count: int
    ip_address: bool
    url_entropy: float
    
    def to_array(self) -> np.ndarray:
        """Convert features to numpy array for ML model"""
        return np.array([
            self.length,
            int(self.https_present),
            int(self.http_present),
            self.special_chars_count,
            self.dots_count,
            self.dashes_count,
            self.underscores_count,
            self.subdomain_count,
            int(self.port_present),
            self.params_count,
            self.fragments_count,
            int(self.ip_address),
            self.url_entropy,
        ], dtype=float)


class PhishingDetector:
    """
    Production-ready phishing detection system
    Combines rule-based and ML-based approaches
    """
    
    # Rule-based thresholds
    MAX_SAFE_URL_LENGTH = 75
    MAX_SUSPICIOUS_URL_LENGTH = 200
    MIN_ENTROPY_SAFE = 3.5
    MAX_ENTROPY_SUSPICIOUS = 6.5
    
    # Suspicious patterns
    SUSPICIOUS_KEYWORDS = {
        'paypal', 'apple', 'google', 'amazon', 'microsoft', 'facebook',
        'bank', 'login', 'verify', 'account', 'confirm', 'urgent',
        'update', 'click', 'act', 'secure', 'alert', 'warning',
        'suspended', 'limited', 'unusual', 'reactivate', 'restore'
    }
    
    SUSPICIOUS_DOMAINS = {
        '.tk', '.ml', '.ga', '.cf',  # Free domains
        '.000webhostapp.com', '.bit.host',
        '.000webhost.com'
    }
    
    # Common typosquatting variations
    LEGITIMATE_DOMAINS = {
        'paypal.com', 'apple.com', 'google.com', 'amazon.com',
        'microsoft.com', 'facebook.com', 'twitter.com', 'instagram.com',
        'linkedin.com', 'github.com', 'youtube.com'
    }
    
    def __init__(self, model_path: Optional[str] = None, 
                 scaler_path: Optional[str] = None):
        """
        Initialize detector with optional pre-trained model
        
        Args:
            model_path: Path to trained model file
            scaler_path: Path to fitted scaler file
        """
        self.ml_model = None
        self.scaler = None
        
        if model_path and scaler_path:
            try:
                self.ml_model = joblib.load(model_path)
                self.scaler = joblib.load(scaler_path)
                logger.info("Loaded pre-trained model and scaler")
            except Exception as e:
                logger.warning(f"Failed to load model: {e}. Will use rule-based only")
    
    def extract_features(self, url: str) -> Tuple[URLFeatures, List[str]]:
        """
        Extract comprehensive features from URL
        
        Args:
            url: URL to analyze
            
        Returns:
            Tuple of URLFeatures and list of warnings
        """
        warnings = []
        
        # Validate URL
        if not url or not isinstance(url, str):
            raise ValueError("Invalid URL: must be non-empty string")
        
        url = url.strip()
        if not url.startswith(('http://', 'https://', 'ftp://')):
            url = 'http://' + url
            warnings.append("URL missing protocol - assumed HTTP")
        
        # Parse URL
        try:
            parsed = urlparse(url)
        except Exception as e:
            raise ValueError(f"Invalid URL format: {e}")
        
        # Extract basic features
        length = len(url)
        https_present = parsed.scheme == 'https'
        http_present = parsed.scheme == 'http'
        
        # Count special characters
        special_chars = re.findall(r'[^a-zA-Z0-9]', url)
        special_chars_count = len(special_chars)
        
        # Count structural elements
        dots_count = url.count('.')
        dashes_count = url.count('-')
        underscores_count = url.count('_')
        
        # Analyze domain and subdomain
        domain_parts = parsed.netloc.split('.')
        subdomain_count = len(domain_parts) - 2  # Exclude base domain and TLD
        if subdomain_count < 0:
            subdomain_count = 0
        
        # Check for port
        port_present = ':' in parsed.netloc and parsed.port is not None
        
        # Count query parameters and fragments
        params_count = len(parse_qs(parsed.query))
        fragments_count = len(parsed.fragment.split('&')) if parsed.fragment else 0
        
        # Check if IP address
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}(:\d+)?$'
        ip_address = bool(re.match(ip_pattern, parsed.netloc))
        
        # Calculate entropy (randomness) of URL
        url_entropy = self._calculate_entropy(url)
        
        features = URLFeatures(
            url=url,
            length=length,
            https_present=https_present,
            http_present=http_present,
            special_chars_count=special_chars_count,
            dots_count=dots_count,
            dashes_count=dashes_count,
            underscores_count=underscores_count,
            subdomain_count=subdomain_count,
            port_present=port_present,
            params_count=params_count,
            fragments_count=fragments_count,
            ip_address=ip_address,
            url_entropy=url_entropy
        )
        
        return features, warnings
    
    @staticmethod
    def _calculate_entropy(text: str) -> float:
        """
        Calculate Shannon entropy of text (measure of randomness)
        
        Args:
            text: Text to analyze
            
        Returns:
            Entropy value (0-8)
        """
        if not text:
            return 0
        
        entropy = 0
        for char in set(text):
            probability = text.count(char) / len(text)
            entropy -= probability * np.log2(probability)
        
        return entropy
    
    def rule_based_classification(self, features: URLFeatures) -> Tuple[PhishingRisk, Dict]:
        """
        Rule-based phishing detection
        
        Args:
            features: Extracted URL features
            
        Returns:
            Tuple of PhishingRisk level and risk factors
        """
        risk_score = 0
        risk_factors = []
        
        # 1. Check URL length (phishing URLs often much longer)
        if features.length > self.MAX_SUSPICIOUS_URL_LENGTH:
            risk_score += 3
            risk_factors.append(f"URL extremely long ({features.length} chars)")
        elif features.length > self.MAX_SAFE_URL_LENGTH:
            risk_score += 1
            risk_factors.append(f"URL moderately long ({features.length} chars)")
        
        # 2. Check HTTPS (legitimate sites use HTTPS)
        if not features.https_present and features.http_present:
            risk_score += 2
            risk_factors.append("Uses HTTP instead of HTTPS")
        
        # 3. Check for IP address (common in phishing)
        if features.ip_address:
            risk_score += 3
            risk_factors.append("Uses IP address instead of domain name")
        
        # 4. Check for excessive subdomains (common phishing tactic)
        if features.subdomain_count > 3:
            risk_score += 2
            risk_factors.append(f"Excessive subdomains ({features.subdomain_count})")
        
        # 5. Check entropy (randomness) - phishing URLs often more random
        if features.url_entropy > self.MAX_ENTROPY_SUSPICIOUS:
            risk_score += 2
            risk_factors.append(f"High URL entropy ({features.url_entropy:.2f}) - suspicious randomness")
        elif features.url_entropy < self.MIN_ENTROPY_SAFE:
            risk_score -= 1  # Reduce risk for legitimate-looking URLs
        
        # 6. Check special characters
        if features.special_chars_count > 10:
            risk_score += 1
            risk_factors.append(f"Excessive special characters ({features.special_chars_count})")
        
        # 7. Check for suspicious keywords in URL
        url_lower = features.url.lower()
        found_keywords = [kw for kw in self.SUSPICIOUS_KEYWORDS if kw in url_lower]
        if found_keywords:
            risk_score += 1
            risk_factors.append(f"Suspicious keywords: {', '.join(found_keywords[:3])}")
        
        # 8. Check for suspicious domain extensions
        suspicious_ext = [ext for ext in self.SUSPICIOUS_DOMAINS if features.url.endswith(ext)]
        if suspicious_ext:
            risk_score += 2
            risk_factors.append(f"Suspicious domain extension: {suspicious_ext[0]}")
        
        # 9. Check for port exposure (legitimate sites hide ports)
        if features.port_present:
            risk_score += 1
            risk_factors.append("Non-standard port exposed")
        
        # 10. Check for excessive parameters
        if features.params_count > 5:
            risk_score += 1
            risk_factors.append(f"Excessive URL parameters ({features.params_count})")
        
        # 11. Typosquatting detection for legitimate domains
        domain = urlparse(features.url).netloc.replace('www.', '')
        for legit_domain in self.LEGITIMATE_DOMAINS:
            if self._is_typosquat(domain, legit_domain):
                risk_score += 3
                risk_factors.append(f"Possible typosquatting of {legit_domain}")
        
        # Determine risk level
        if risk_score >= 6:
            risk_level = PhishingRisk.HIGH_RISK
        elif risk_score >= 4:
            risk_level = PhishingRisk.MEDIUM_RISK
        elif risk_score >= 2:
            risk_level = PhishingRisk.LOW_RISK
        else:
            risk_level = PhishingRisk.SAFE
        
        return risk_level, {
            'risk_score': risk_score,
            'risk_factors': risk_factors,
            'num_factors': len(risk_factors)
        }
    
    @staticmethod
    def _is_typosquat(suspected: str, legitimate: str) -> bool:
        """
        Detect typosquatting attempts
        
        Args:
            suspected: Suspected typosquat domain
            legitimate: Legitimate domain
            
        Returns:
            True if likely typosquat, False otherwise
        """
        # Remove common prefixes
        suspected = suspected.replace('www.', '')
        legitimate = legitimate.replace('www.', '')
        
        # Character similarity check (Levenshtein distance)
        if len(suspected) < 5 or len(legitimate) < 5:
            return False
        
        # Simple similarity check
        if suspected == legitimate:
            return False
        
        # Check if one is substring of another (domain replacement)
        if legitimate in suspected or suspected in legitimate:
            return True
        
        # Check for common character substitutions
        confusables = {'0': 'o', '1': 'l', '5': 's', '3': 'e'}
        for digit, letter in confusables.items():
            if suspected == legitimate.replace(letter, digit):
                return True
        
        return False
    
    def ml_classification(self, features: URLFeatures) -> Tuple[float, PhishingRisk]:
        """
        ML-based classification (if model available)
        
        Args:
            features: Extracted URL features
            
        Returns:
            Tuple of confidence score and risk level
        """
        if self.ml_model is None or self.scaler is None:
            return 0.5, PhishingRisk.MEDIUM_RISK
        
        try:
            X = features.to_array().reshape(1, -1)
            X_scaled = self.scaler.transform(X)
            
            prediction = self.ml_model.predict(X_scaled)[0]
            probability = self.ml_model.predict_proba(X_scaled)[0]
            
            # Map prediction to risk level
            risk_level = PhishingRisk(int(prediction))
            confidence = probability[int(prediction)]
            
            return confidence, risk_level
        except Exception as e:
            logger.error(f"ML classification error: {e}")
            return 0.5, PhishingRisk.MEDIUM_RISK
    
    def classify_url(self, url: str, 
                     use_ml: bool = True,
                     ml_weight: float = 0.4) -> Dict:
        """
        Comprehensive URL classification combining rule-based and ML
        
        Args:
            url: URL to classify
            use_ml: Whether to use ML model if available
            ml_weight: Weight of ML prediction (0-1), rest is rule-based
            
        Returns:
            Classification result with reasoning
        """
        try:
            # Extract features
            features, warnings = self.extract_features(url)
            
            # Rule-based classification
            rule_risk, rule_details = self.rule_based_classification(features)
            rule_score = rule_risk.value
            
            # ML classification (if available)
            ml_confidence = 0
            ml_risk = rule_risk
            if use_ml and self.ml_model is not None:
                ml_confidence, ml_risk = self.ml_classification(features)
                ml_score = ml_risk.value
                # Weighted ensemble
                final_score = (rule_score * (1 - ml_weight) + 
                              ml_score * ml_weight)
                final_risk = PhishingRisk(min(3, int(np.ceil(final_score))))
            else:
                final_risk = rule_risk
                final_score = rule_score
            
            result = {
                'url': url,
                'classification': final_risk.name,
                'risk_level': final_risk.value,
                'confidence': float(ml_confidence) if use_ml else None,
                'is_phishing': final_risk in [PhishingRisk.HIGH_RISK, PhishingRisk.MEDIUM_RISK],
                'rule_based': {
                    'risk_level': rule_risk.name,
                    'risk_score': rule_details['risk_score'],
                    'factors': rule_details['risk_factors']
                },
                'features': {
                    'length': features.length,
                    'https': features.https_present,
                    'subdomains': features.subdomain_count,
                    'ip_address': features.ip_address,
                    'entropy': round(features.url_entropy, 2),
                    'params': features.params_count
                },
                'warnings': warnings
            }
            
            logger.info(f"Classified {url}: {final_risk.name}")
            return result
        
        except Exception as e:
            logger.error(f"Classification error for {url}: {e}")
            return {
                'url': url,
                'error': str(e),
                'classification': 'ERROR',
                'is_phishing': None
            }


class PhishingModelTrainer:
    """Train and evaluate phishing detection models"""
    
    def __init__(self):
        self.detector = PhishingDetector()
        self.model = None
        self.scaler = None
        self.feature_names = [
            'length', 'https', 'http', 'special_chars', 'dots',
            'dashes', 'underscores', 'subdomains', 'port',
            'params', 'fragments', 'ip_address', 'entropy'
        ]
    
    def generate_dataset(self, num_samples: int = 500) -> Tuple[List, List]:
        """
        Generate synthetic dataset for training
        
        Args:
            num_samples: Number of samples to generate
            
        Returns:
            Tuple of features list and labels list
        """
        import random
        
        X = []
        y = []
        
        # Safe URLs (class 0)
        safe_urls = [
            'https://www.google.com',
            'https://github.com/torvalds/linux',
            'https://api.github.com/repos',
            'https://www.amazon.com/s?k=laptop',
            'https://docs.python.org/3/',
            'https://www.wikipedia.org/wiki/Python',
            'https://stackoverflow.com/questions',
            'https://www.linkedin.com/jobs',
            'https://www.github.com/users/torvalds',
            'https://www.apple.com/products',
        ]
        
        # Phishing URLs (class 3 - high risk)
        phishing_urls = [
            'http://paypa1.com/verify-account',
            'http://192.168.1.1:8080/verify.php',
            'http://google-account-verify.tk/login',
            'http://apple.support.verify-now.ml/update',
            'http://amazon-security-alert.cf/action',
            'http://verify_paypal_confirm_now.cf',
            'http://bit.host/login.php?verify=1&code=2&id=3',
            'http://login-google-account-now.ga/secure',
            'http://microsoft-update-urgent-action.ml',
            'http://facebook-confirm-identity.tk/verify',
        ]
        
        # Medium risk URLs
        medium_urls = [
            'http://example.com/login',
            'http://website.co.uk/verify.php',
            'http://subdomain.example.com/confirm',
            'https://example.com/long/path/to/resource/which/is/quite/lengthy',
        ]
        
        # Generate safe URLs variants
        for url in safe_urls:
            for _ in range(num_samples // (len(safe_urls) * 3)):
                try:
                    features, _ = self.detector.extract_features(url)
                    X.append(features.to_array())
                    y.append(PhishingRisk.SAFE.value)
                except:
                    pass
        
        # Generate phishing URLs variants
        for url in phishing_urls:
            for _ in range(num_samples // (len(phishing_urls) * 3)):
                try:
                    features, _ = self.detector.extract_features(url)
                    X.append(features.to_array())
                    y.append(PhishingRisk.HIGH_RISK.value)
                except:
                    pass
        
        # Generate medium risk variants
        for url in medium_urls:
            for _ in range(num_samples // (len(medium_urls) * 3)):
                try:
                    features, _ = self.detector.extract_features(url)
                    X.append(features.to_array())
                    y.append(PhishingRisk.MEDIUM_RISK.value)
                except:
                    pass
        
        return X[:num_samples], y[:num_samples]
    
    def train(self, X, y):
        """
        Train ML model
        
        Args:
            X: Feature array
            y: Label array
        """
        X = np.array(X)
        y = np.array(y)
        
        # Scale features
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X_scaled, y, test_size=0.2, random_state=42, stratify=y
        )
        
        # Train Random Forest
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            min_samples_split=5,
            min_samples_leaf=2,
            class_weight='balanced',
            random_state=42,
            n_jobs=-1
        )
        
        self.model.fit(X_train, y_train)
        
        # Evaluate
        y_pred = self.model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        
        logger.info(f"Model trained. Accuracy: {accuracy:.4f}")
        
        return {
            'model': self.model,
            'scaler': self.scaler,
            'X_test': X_test,
            'y_test': y_test,
            'y_pred': y_pred,
            'accuracy': accuracy
        }
    
    def evaluate(self, X_test, y_test, y_pred):
        """Generate evaluation metrics and plots"""
        # Calculate metrics
        accuracy = accuracy_score(y_test, y_pred)
        cm = confusion_matrix(y_test, y_pred)
        f1 = f1_score(y_test, y_pred, average='weighted', zero_division=0)
        
        # Get unique labels present in data
        unique_labels = sorted(np.unique(np.concatenate([y_test, y_pred])))
        label_names = [PhishingRisk(int(l)).name for l in unique_labels]
        
        # Classification report
        report = classification_report(y_test, y_pred, 
                                      labels=unique_labels,
                                      target_names=label_names)
        
        results = {
            'accuracy': accuracy,
            'f1_score': f1,
            'confusion_matrix': cm,
            'classification_report': report
        }
        
        logger.info(f"\nAccuracy: {accuracy:.4f}")
        logger.info(f"F1-Score: {f1:.4f}")
        logger.info(f"\nConfusion Matrix:\n{cm}")
        logger.info(f"\n{report}")
        
        return results


# Utility functions for batch processing
def batch_classify(urls: List[str], 
                   detector: PhishingDetector) -> List[Dict]:
    """
    Classify multiple URLs
    
    Args:
        urls: List of URLs to classify
        detector: PhishingDetector instance
        
    Returns:
        List of classification results
    """
    results = []
    for url in urls:
        result = detector.classify_url(url)
        results.append(result)
    return results


def save_results(results: List[Dict], filename: str = 'phishing_results.json'):
    """Save results to JSON file"""
    with open(filename, 'w') as f:
        json.dump(results, f, indent=2, default=str)
    logger.info(f"Results saved to {filename}")


if __name__ == '__main__':
    # Demo: Rule-based only (no model)
    detector = PhishingDetector()
    
    # Test URLs
    test_urls = [
        'https://www.google.com',
        'https://github.com/torvalds/linux',
        'http://paypa1.com/verify-account',
        'http://192.168.1.1:8080/verify.php',
        'https://example.com/login?redirect=http://evil.com',
    ]
    
    print("\n" + "="*70)
    print("PHISHING DETECTION SYSTEM - RULE-BASED DEMO")
    print("="*70)
    
    results = batch_classify(test_urls, detector)
    
    for result in results:
        print(f"\nURL: {result['url']}")
        print(f"Classification: {result['classification']}")
        print(f"Is Phishing: {result['is_phishing']}")
        if 'rule_based' in result:
            print(f"Risk Factors: {', '.join(result['rule_based']['factors'][:3])}")

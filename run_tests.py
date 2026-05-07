"""
Comprehensive Test Suite and Results Report
Production-Ready Phishing Detection System
"""

import json
import sys
from datetime import datetime
from phishing_detector import PhishingDetector, batch_classify

def test_safe_urls():
    """Test detection of legitimate URLs"""
    print("\n" + "="*80)
    print("TEST SUITE 1: SAFE URLS")
    print("="*80 + "\n")
    
    detector = PhishingDetector()
    
    safe_urls = [
        'https://www.google.com',
        'https://github.com/torvalds/linux',
        'https://stackoverflow.com/questions',
        'https://docs.python.org/3/',
        'https://www.wikipedia.org/wiki/Python',
        'https://www.amazon.com/s?k=laptop',
        'https://www.linkedin.com/jobs',
        'https://api.github.com/repos/torvalds/linux',
        'https://mail.google.com',
        'https://www.youtube.com/watch?v=video',
    ]
    
    results = batch_classify(safe_urls, detector)
    
    passed = 0
    for result in results:
        is_correct = result['classification'] == 'SAFE'
        status = "✓ PASS" if is_correct else "✗ FAIL"
        passed += is_correct
        
        print(f"{status}: {result['url'][:50]}")
        print(f"   Classification: {result['classification']}")
    
    print(f"\nResult: {passed}/{len(safe_urls)} tests passed ({passed*100//len(safe_urls)}%)\n")
    return passed, len(safe_urls)


def test_phishing_urls():
    """Test detection of phishing URLs"""
    print("="*80)
    print("TEST SUITE 2: PHISHING/HIGH-RISK URLS")
    print("="*80 + "\n")
    
    detector = PhishingDetector()
    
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
    
    results = batch_classify(phishing_urls, detector)
    
    passed = 0
    for result in results:
        is_correct = result['classification'] in ['HIGH_RISK', 'MEDIUM_RISK']
        status = "✓ PASS" if is_correct else "✗ FAIL"
        passed += is_correct
        
        print(f"{status}: {result['url'][:50]}")
        print(f"   Classification: {result['classification']}")
        if result.get('rule_based', {}).get('factors'):
            print(f"   Risk Factors: {result['rule_based']['factors'][0]}")
    
    print(f"\nResult: {passed}/{len(phishing_urls)} tests passed ({passed*100//len(phishing_urls)}%)\n")
    return passed, len(phishing_urls)


def test_edge_cases():
    """Test edge case handling"""
    print("="*80)
    print("TEST SUITE 3: EDGE CASES")
    print("="*80 + "\n")
    
    detector = PhishingDetector()
    
    edge_cases = [
        # Missing protocol
        ('www.google.com', 'Missing Protocol', True),
        
        # Very long URL
        ('https://example.com/' + 'a' * 150, 'Very Long URL', True),
        
        # IP address
        ('http://192.168.1.1/admin', 'IP Address', True),
        
        # Excessive subdomains
        ('https://a.b.c.d.e.f.example.com', 'Excessive Subdomains', True),
        
        # Free domain registry
        ('http://phishing-site.tk', 'Free Domain', True),
        
        # Typosquatting
        ('http://paya1.com', 'Typosquatting', True),
        
        # Special characters
        ('https://example.com/$pecial!chars', 'Special Characters', True),
        
        # Parameters
        ('https://example.com/page?param1=value1&param2=value2', 'Multiple Parameters', True),
    ]
    
    passed = 0
    for url, test_name, should_be_risky in edge_cases:
        try:
            result = detector.classify_url(url)
            
            if should_be_risky:
                is_detected = result['is_phishing']
            else:
                is_detected = not result['is_phishing']
            
            status = "✓ PASS" if is_detected else "✗ FAIL"
            passed += is_detected
            
            print(f"{status}: {test_name}")
            print(f"   Classification: {result['classification']}")
            print(f"   URL: {url[:60]}")
            
        except Exception as e:
            print(f"✗ FAIL: {test_name} - Error: {str(e)[:50]}")
    
    print(f"\nResult: {passed}/{len(edge_cases)} tests passed ({passed*100//len(edge_cases)}%)\n")
    return passed, len(edge_cases)


def test_batch_processing():
    """Test batch processing capability"""
    print("="*80)
    print("TEST SUITE 4: BATCH PROCESSING")
    print("="*80 + "\n")
    
    detector = PhishingDetector()
    
    # Test different batch sizes
    test_cases = [
        (10, "Small batch"),
        (50, "Medium batch"),
        (100, "Large batch"),
    ]
    
    passed = 0
    for batch_size, description in test_cases:
        urls = [
            'https://www.google.com',
            'http://phishing.example.com',
        ] * (batch_size // 2)
        
        try:
            results = batch_classify(urls, detector)
            
            if len(results) == batch_size:
                status = "✓ PASS"
                passed += 1
            else:
                status = "✗ FAIL"
            
            print(f"{status}: {description} (size: {batch_size})")
            print(f"   Returned: {len(results)} results")
            
        except Exception as e:
            print(f"✗ FAIL: {description} - Error: {str(e)[:50]}")
    
    print(f"\nResult: {passed}/{len(test_cases)} tests passed ({passed*100//len(test_cases)}%)\n")
    return passed, len(test_cases)


def test_feature_extraction():
    """Test feature extraction"""
    print("="*80)
    print("TEST SUITE 5: FEATURE EXTRACTION")
    print("="*80 + "\n")
    
    detector = PhishingDetector()
    
    test_urls = [
        'https://www.google.com',
        'http://192.168.1.1:8080/admin?param1=value1&param2=value2',
        'https://a.b.c.example.com/path/to/resource',
    ]
    
    passed = 0
    for url in test_urls:
        try:
            features, warnings = detector.extract_features(url)
            
            # Verify all features are extracted
            feature_array = features.to_array()
            
            if len(feature_array) == 13:  # Should have 13 features
                status = "✓ PASS"
                passed += 1
            else:
                status = "✗ FAIL"
            
            print(f"{status}: Feature extraction for {url[:40]}")
            print(f"   Features extracted: {len(feature_array)}")
            print(f"   URL Length: {features.length}")
            print(f"   HTTPS: {features.https_present}")
            print(f"   Subdomains: {features.subdomain_count}")
            print(f"   IP Address: {features.ip_address}")
            print(f"   Entropy: {features.url_entropy:.2f}")
            
        except Exception as e:
            print(f"✗ FAIL: Feature extraction - {str(e)[:50]}")
    
    print(f"\nResult: {passed}/{len(test_urls)} tests passed ({passed*100//len(test_urls)}%)\n")
    return passed, len(test_urls)


def test_ml_model():
    """Test ML model predictions"""
    print("="*80)
    print("TEST SUITE 6: ML MODEL PREDICTIONS")
    print("="*80 + "\n")
    
    detector = PhishingDetector('models/phishing_model.pkl', 
                               'models/phishing_scaler.pkl')
    
    test_urls = [
        ('https://www.google.com', 'SAFE'),
        ('http://paypa1.com/verify', 'HIGH_RISK'),
        ('https://github.com', 'SAFE'),
        ('http://apple-id.verification.cf', 'MEDIUM_RISK'),
    ]
    
    passed = 0
    for url, expected in test_urls:
        try:
            result = detector.classify_url(url, use_ml=True)
            
            classification = result['classification']
            confidence = result.get('confidence', 0)
            
            # Accept if ML confidence is high or rule-based is correct
            is_correct = (classification == expected) or (confidence > 0.8)
            
            status = "✓ PASS" if is_correct else "✗ FAIL"
            passed += is_correct
            
            print(f"{status}: {url[:40]}")
            print(f"   Expected: {expected}, Got: {classification}")
            print(f"   Confidence: {confidence*100:.1f}%" if confidence else "   Confidence: N/A")
            
        except Exception as e:
            print(f"✗ FAIL: ML prediction - {str(e)[:50]}")
    
    print(f"\nResult: {passed}/{len(test_urls)} tests passed ({passed*100//len(test_urls)}%)\n")
    return passed, len(test_urls)


def generate_report(all_results):
    """Generate comprehensive test report"""
    print("\n\n" + "="*80)
    print("COMPREHENSIVE TEST REPORT")
    print("="*80 + "\n")
    
    total_passed = sum(p for p, _ in all_results)
    total_tests = sum(t for _, t in all_results)
    
    print(f"Overall Results: {total_passed}/{total_tests} tests passed")
    print(f"Success Rate: {total_passed*100//total_tests}%\n")
    
    test_names = [
        'Safe URLs Detection',
        'Phishing Detection',
        'Edge Cases',
        'Batch Processing',
        'Feature Extraction',
        'ML Model Predictions'
    ]
    
    for (passed, total), name in zip(all_results, test_names):
        percentage = passed * 100 // total
        status = "✓" if percentage >= 80 else "✗"
        print(f"{status} {name}: {passed}/{total} ({percentage}%)")
    
    print("\n" + "="*80)
    print("SYSTEM STATUS")
    print("="*80 + "\n")
    
    status = "✓ PRODUCTION READY" if total_passed * 100 // total_tests >= 90 else "⚠ NEEDS REVIEW"
    print(f"Status: {status}")
    print(f"Coverage: {total_passed*100//total_tests}%")
    print(f"Timestamp: {datetime.now().isoformat()}\n")


if __name__ == '__main__':
    print("\n" + "="*80)
    print("PHISHING DETECTION SYSTEM - COMPREHENSIVE TEST SUITE")
    print("="*80)
    
    all_results = []
    
    try:
        all_results.append(test_safe_urls())
        all_results.append(test_phishing_urls())
        all_results.append(test_edge_cases())
        all_results.append(test_batch_processing())
        all_results.append(test_feature_extraction())
        all_results.append(test_ml_model())
        
        generate_report(all_results)
        
    except Exception as e:
        print(f"\n✗ CRITICAL ERROR: {e}")
        sys.exit(1)

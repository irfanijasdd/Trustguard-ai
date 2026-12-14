import unittest
from app import create_app, db, User, analyze_message, analyze_url, analyze_phone, analyze_username

class TrustGuardTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': 'test-secret-key',
            'SQLALCHEMY_DATABASE_URI': 'sqlite://',
            'WTF_CSRF_ENABLED': False,
            'RATELIMIT_ENABLED': False,
        })
        self.client = self.app.test_client()
        with self.app.app_context():
            db.drop_all(); db.create_all()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove(); db.drop_all()

    def test_message_flags_otp_and_urgency(self):
        result = analyze_message('Urgent: send your OTP immediately')
        self.assertGreaterEqual(result['score'], 40)
        self.assertIn(result['level'], ['Medium', 'High', 'Critical'])

    def test_url_does_not_fetch_external_site(self):
        result = analyze_url('http://login-example.test/verify')
        self.assertGreater(result['score'], 0)

    def test_phone_is_format_only(self):
        result = analyze_phone('+91 98765 43210')
        self.assertIn('format check only', result['explanation'].lower())

    def test_username_flags_impersonation_style_terms(self):
        result = analyze_username('@official_support1234')
        self.assertGreater(result['score'], 0)
        self.assertIn('pattern screening only', result['explanation'].lower())

    def test_username_scan_api(self):
        self.client.post('/register', data={'email':'username@example.com','password':'A-very-long-Test-password9!'})
        response = self.client.post('/api/scan/username', json={'value':'@example_user'})
        self.assertEqual(response.status_code, 200)
        self.assertIn('score', response.get_json())

    def test_registration_and_authenticated_scan(self):
        response = self.client.post('/register', data={'email':'student@example.com','password':'A-very-long-Test-password9!'})
        self.assertEqual(response.status_code, 302)
        response = self.client.post('/api/scan/message', json={'value':'Urgent send OTP now'})
        self.assertEqual(response.status_code, 200)
        self.assertIn('score', response.get_json())

if __name__ == '__main__':
    unittest.main()

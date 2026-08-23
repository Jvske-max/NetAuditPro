import unittest
from core.geo import obtener_geolocalizacion

class TestGeo(unittest.TestCase):
    def test_localhost(self):
        result = obtener_geolocalizacion("localhost")
        self.assertEqual(result["status"], "local")
        self.assertEqual(result["message"], "Red de área local (Loopback)")

    def test_private_ip(self):
        result = obtener_geolocalizacion("192.168.1.100")
        self.assertEqual(result["status"], "local")
        self.assertEqual(result["message"], "Red privada (RFC 1918)")

    def test_another_private_ip(self):
        result = obtener_geolocalizacion("10.0.0.5")
        self.assertEqual(result["status"], "local")
        self.assertEqual(result["message"], "Red privada (RFC 1918)")

if __name__ == "__main__":
    unittest.main()

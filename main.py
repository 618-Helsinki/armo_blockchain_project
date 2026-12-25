import unittest


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover("tests")
    resultat = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if resultat.wasSuccessful() else 1)

import unittest


class Smoke(unittest.TestCase):
    def test_python_runner(self):
        self.assertEqual(sum([2, 3, 5]), 10)

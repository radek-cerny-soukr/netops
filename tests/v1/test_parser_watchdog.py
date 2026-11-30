import time
import unittest
from unittest.mock import patch

from parser_watchdog import measured_growth
from work_count import Volume, steps, track


def copies_the_rest(items):
    # Linear steps, quadratic work: every iteration copies the remaining list.
    total = 0
    for index in range(len(items)):
        total += len(items[index:])
    return total


def walks_once(items):
    total = 0
    for index in range(len(items)):
        total += items[index]
    return total


class Watchdog(unittest.TestCase):
    def test_returns_parser_result(self):
        self.assertEqual(measured_growth(lambda n: 'x' * n, len, small=10, big=None), 10)

    def test_kills_a_blocked_parser(self):
        with self.assertRaisesRegex(AssertionError, 'watchdog'):
            measured_growth(str, lambda _: time.sleep(30), timeout=0.05, big=None)

    def test_reports_child_assertions(self):
        def fail(_):
            raise ValueError('parser failure')
        with self.assertRaisesRegex(AssertionError, 'parser failure'):
            measured_growth(str, fail, big=None)

    def test_the_large_input_is_an_explicit_choice(self):
        with self.assertRaises(TypeError):
            measured_growth(str, len)

    def test_rejects_superlinear_growth(self):
        # Fixed step counts exercise the growth check in the child.
        with patch('parser_watchdog.steps', side_effect=[(None, 100), (None, 1600)]):
            with self.assertRaisesRegex(AssertionError, r"\('steps', 100, 1600\)"):
                measured_growth(str, len, big=None)

    def test_accepts_linear_growth_with_overhead(self):
        with patch('parser_watchdog.steps', side_effect=[(None, 100), (None, 600)]):
            self.assertEqual(measured_growth(lambda n: 'x' * n, len, small=10, big=None), 10)

    def test_counts_loop_iterations(self):
        def quadratic(text):
            total = 0
            for first in text:
                for second in text:
                    total += first == second
            return total
        with self.assertRaisesRegex(AssertionError, r"\('steps', \d+, \d+\)"):
            measured_growth(lambda n: 'x' * n, quadratic, small=50, big=None)
        self.assertEqual(measured_growth(lambda n: 'x' * n, lambda text: sum(1 for _ in text), small=50, big=None), 50)

    def test_review_reproduction_copy_of_the_rest_per_item(self):
        # The review reproduction: copying the rest of the list in every iteration kept the steps
        # linear (104/404 for 50/200 items) and was accepted. The copied elements (1 275/20 100)
        # are counted now, so the quadratic version fails and the linear walk passes.
        build = lambda n: list(range(n))
        _, small = steps(copies_the_rest, build(50))
        _, large = steps(copies_the_rest, build(200))
        self.assertLess(large, small * 6, (small, large))  # the step counts alone look linear
        handed = []
        for size in (50, 200):
            volume = Volume()
            copies_the_rest(track(build(size), volume))
            handed.append(volume.elements)
        self.assertEqual(handed, [1275, 20100])
        with self.assertRaisesRegex(AssertionError, r"\('elements', 1275, 20100\)"):
            measured_growth(build, copies_the_rest, small=50, big=None)
        self.assertEqual(measured_growth(build, walks_once, small=50, big=None), 1225)

    def test_counts_every_way_of_taking_elements(self):
        volume = Volume()
        items = track([0, 1, 2, 3], volume)
        list(items); items[1:3]; items.copy(); items[0]; items + [9]; list(reversed(items)); 3 in items
        self.assertEqual(volume.elements, 4 + 2 + 4 + 1 + 5 + 4 + 4)
        nested = track(([1, 2], 'text'), volume, depth=2)
        before = volume.elements
        self.assertEqual(sum(nested[0]), 3)
        self.assertEqual(volume.elements - before, 1 + 2)
        self.assertEqual(nested[1], 'text')

    def test_copies_inside_a_tuple_input_are_counted(self):
        # Like the default rendering test: (snapshot, commands) with a copy per command.
        def per_command(value):
            return sum(len(value[1][:]) for _ in value[1])
        with self.assertRaisesRegex(AssertionError, r"\('elements', \d+, \d+\)"):
            measured_growth(lambda n: ('snapshot', [1] * n), per_command, small=50, big=None)

    def test_runs_the_big_input_when_asked(self):
        # big=64 sends the 10 * 4 * 64 input to the run, which blocks here, whatever the step counts.
        with self.assertRaisesRegex(AssertionError, 'watchdog'):
            measured_growth(lambda n: n, lambda n: n >= 2560 and time.sleep(30) or sum(1 for _ in range(n)),
                            small=10, timeout=2, big=64)
        with self.assertRaisesRegex(AssertionError, 'watchdog'):
            measured_growth(lambda n: n, lambda n: n >= 2560 and time.sleep(30), small=10, timeout=2, big=64)
        # Without the big input the same run passes.
        self.assertEqual(measured_growth(lambda n: n, lambda n: n >= 2560 and time.sleep(30) or sum(1 for _ in range(n)),
                                         small=10, timeout=20, big=None), 10)


if __name__ == '__main__':
    unittest.main()

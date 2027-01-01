"""Write a Markdown summary of CI test and coverage results to stdout

This reads the following files from the current directory:

    tox.ini                         List of expected test configurations
    results-py3XX-<platform>.xml    JUnit test results for each of them
    coverage.json                   Merged coverage report

The results of the other CI jobs are read from the environment variables
PRE_COMMIT_RESULT, BANDIT_RESULT, MYPY_RESULT, PYLINT_RESULT, and
TEST_RESULT.

"""

from collections import defaultdict
import json
from math import floor
import os
from pathlib import Path
import re
from statistics import mean
import xml.etree.ElementTree as ET


_PLATFORMS = {'linux': 'Linux', 'darwin': 'macOS', 'windows': 'Windows'}

_CHECKS = {'pre-commit': 'PRE_COMMIT_RESULT', 'bandit': 'BANDIT_RESULT',
           'mypy': 'MYPY_RESULT', 'pylint': 'PYLINT_RESULT'}

_MAX_FAILURES = 50
_MAX_MESSAGE_LEN = 200
_NUM_SLOWEST = 10


def _code(text):
    """Format text as code which is safe to use in a table"""

    text = ' '.join(text.split()).replace('`', "'").replace('|', '\\|')

    if len(text) > _MAX_MESSAGE_LEN:
        text = text[:_MAX_MESSAGE_LEN] + '...'

    return f'`{text}`' if text else ''


def _table(*rows):
    """Print a table, where the first row is the header"""

    for i, row in enumerate(rows):
        print('| ' + ' | '.join(row) + ' |')

        if i == 0:
            print('|' + ' --- |' * len(row))

    print()


def _details(title):
    """Print the start of a collapsed section"""

    print(f'<details><summary>{title}</summary>\n')


def _duration(seconds):
    """Format a duration in minutes and seconds"""

    return f'{int(seconds) // 60}m {int(seconds) % 60:02d}s'


def _percent(value):
    """Format a percentage, rounding down so only full coverage is 100%"""

    return f'{floor(value * 100) / 100:g}%'


def _line_ranges(lines):
    """Format line numbers, combining consecutive lines into ranges"""

    ranges = []

    for line in lines:
        if ranges and line == ranges[-1][1] + 1:
            ranges[-1][1] = line
        else:
            ranges.append([line, line])

    return [str(start) if start == end else f'{start}-{end}'
            for start, end in ranges]


def _config_name(config):
    """Return the display name of a Python version and platform"""

    minor, platform = config
    return f'{_PLATFORMS.get(platform, platform)} 3.{minor}'


class _Results:
    """Test results for one Python version and platform"""

    def __init__(self, path):
        suite = next(ET.parse(path).getroot().iter('testsuite'))

        self.duration = float(suite.get('time', 0))
        self.times = defaultdict(float)
        self.skipped = {}
        self.failed = {}

        for case in suite.iter('testcase'):
            classname = case.get('classname', '').removeprefix('tests.')
            name = f'{classname}.{case.get("name")}'
            self.times[name] += float(case.get('time', 0))

            for child in case:
                message = child.get('message') or child.text or ''

                if child.tag in ('failure', 'error'):
                    self.failed.setdefault(name, message)
                elif child.tag == 'skipped':
                    self.skipped[name] = message

        # The total count for the test suite also includes subtests
        self.num_run = int(suite.get('tests', 0)) - len(self.skipped)
        self.num_passed = len(self.times.keys() - self.skipped.keys() -
                              self.failed.keys())

    def __str__(self):
        counts = [f'{self.num_passed:,} passed']

        if self.failed:
            counts.insert(0, f'**{len(self.failed):,} failed**')

        if self.skipped:
            counts.append(f'{len(self.skipped):,} skipped')

        return f'{"❌" if self.failed else "✅"} {", ".join(counts)} ' \
               f'({_duration(self.duration)})'


def _expected_configs():
    """Return the Python minor versions and platforms tested by tox"""

    matches = re.findall(r'^ +py3(\w+|\{[\w,]+\})-(\w+|\{[\w,]+\})$',
                         Path('tox.ini').read_text(encoding='utf-8'), re.M)

    # The same configurations can be listed more than once
    return list(dict.fromkeys(
        (minor, platform) for minors, platforms in matches
        for minor in minors.strip('{}').split(',')
        for platform in platforms.strip('{}').split(',')))


def _load_results(configs):
    """Load the test results which are available"""

    results = {}

    for minor, platform in configs:
        try:
            results[minor, platform] = \
                _Results(f'results-py3{minor}-{platform}.xml')
        except (OSError, ET.ParseError, StopIteration):
            pass

    return results


def _load_coverage():
    """Load the merged coverage report, if available"""

    try:
        return json.loads(Path('coverage.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def _print_overview(configs, results, coverage):
    """Print the overall status and the results for each configuration"""

    num_passed = sum(not result.failed for result in results.values())

    # Also catch test jobs which failed outside of the tests themselves
    tests_ok = num_passed == len(configs) and \
        os.environ.get('TEST_RESULT', 'success') == 'success'

    checks = {name: os.environ.get(var) or 'no result'
              for name, var in _CHECKS.items()}
    checks_ok = all(result == 'success' for result in checks.values())

    status = f'{num_passed} of {len(configs)} test configurations passed'

    if coverage:
        status += f', {_percent(coverage["totals"]["percent_covered"])} coverage'

    failed_checks = [name for name, result in checks.items()
                     if result == 'failure']

    if failed_checks:
        status += f', {" and ".join(failed_checks)} failed'

    print(f'## {"✅" if tests_ok and checks_ok else "❌"} {status}\n')

    print(' · '.join(f'{name} ✅' if result == 'success' else
                     f'{name} ❌ ({result})'
                     for name, result in checks.items()) + '\n')

    if not tests_ok and num_passed == len(configs):
        print('A test job failed outside of the tests themselves.\n')

    platforms = list(dict.fromkeys(platform for _, platform in configs))
    rows = [['Python'] + [_PLATFORMS.get(p, p) for p in platforms]]

    for minor in dict.fromkeys(minor for minor, _ in configs):
        rows.append([f'3.{minor}'] +
                    [str(results.get((minor, platform), '❌ No results'))
                     if (minor, platform) in configs else 'Not tested'
                     for platform in platforms])

    _table(*rows)

    num_run = sum(result.num_run for result in results.values())
    print(f'{num_run:,} tests and subtests were run in total.\n')


def _print_failures(results):
    """Print the tests which failed and where"""

    failures = defaultdict(list)

    for config, result in results.items():
        for name, message in result.failed.items():
            failures[name].append((_config_name(config), message))

    if failures:
        print('### Failed tests\n')

        _table(['Test', 'Failed on', 'Message'],
               *([_code(name), ', '.join(config for config, _ in failed),
                  _code(failed[0][1])]
                 for name, failed in list(failures.items())[:_MAX_FAILURES]))

        if len(failures) > _MAX_FAILURES:
            print(f'{len(failures) - _MAX_FAILURES} more not shown.\n')


def _print_coverage(coverage):
    """Print the overall coverage and any files not fully covered"""

    print('### Coverage\n')

    if not coverage:
        print('❌ No coverage report is available.\n')
        return

    totals = coverage['totals']

    print(f'{totals["covered_lines"]:,} of {totals["num_statements"]:,} '
          f'statements and {totals["covered_branches"]:,} of '
          f'{totals["num_branches"]:,} branches are covered.\n')

    rows = []

    for name, info in sorted(coverage['files'].items()):
        missing = _line_ranges(info['missing_lines'])

        # A negative line number represents exiting the code block
        missing += [f'{start}→{end if end > 0 else "exit"}'
                    for start, end in info['missing_branches']
                    if start not in info['missing_lines'] and
                    end not in info['missing_lines']]

        if missing:
            rows.append([_code(name), _percent(info['summary']['percent_covered']),
                         _code(', '.join(missing))])

    if rows:
        _table(['File', 'Coverage', 'Missing lines and branches'], *rows)


def _print_never_run(results):
    """Print the tests which were skipped in every configuration"""

    skipped = set.intersection(*(set(result.skipped)
                                 for result in results.values()))

    if skipped:
        reasons = next(iter(results.values())).skipped

        _details(f'Tests skipped in every configuration ({len(skipped)})')
        _table(['Test', 'Reason'],
               *([_code(name), _code(reasons[name])]
                 for name in sorted(skipped)))
        print('</details>\n')


def _print_slowest(results):
    """Print the tests which took the longest to run"""

    times = defaultdict(list)

    for config, result in results.items():
        for name, seconds in result.times.items():
            if name not in result.skipped:
                times[name].append((seconds, _config_name(config)))

    averages = {name: mean(seconds for seconds, _ in values)
                for name, values in times.items()}

    slowest = sorted(averages, key=averages.get, reverse=True)[:_NUM_SLOWEST]

    rows = []

    for name in slowest:
        longest, config = max(times[name])
        rows.append([_code(name), f'{averages[name]:.1f}s',
                     f'{longest:.1f}s on {config}'])

    _details('Slowest tests')
    _table(['Test', 'Average', 'Longest'], *rows)
    print('</details>\n')


def main():
    """Write a summary of the test and coverage results"""

    configs = _expected_configs()
    results = _load_results(configs)
    coverage = _load_coverage()

    _print_overview(configs, results, coverage)
    _print_failures(results)
    _print_coverage(coverage)

    if len(results) == len(configs):
        _print_never_run(results)

    if results:
        _print_slowest(results)


if __name__ == '__main__':
    main()

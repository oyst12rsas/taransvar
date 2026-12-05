"""Resource pressure must not flap the issue lifecycle when a value hovers at a threshold."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / 'misc'))
from operations_actions import gate_pressure, gate_settings
from operations_issues import observe


CONFIG = dict(disk_used_percent=85, memory_available_percent=10, load_per_cpu=2)


def sample(memory=40.0, disk=50.0, load=0.1):
    triggered = disk >= 85 or memory <= 10 or load >= 2
    return dict(disk_used_percent=disk, memory_available_percent=memory, load_per_cpu=load,
                disk_used_bytes=0, disk_available_bytes=0, triggered=triggered)


def tick(state, values, now, config=CONFIG):
    gated = gate_pressure(state, values, config, now)
    observe(state, 'resource', {'pressure': 'Configured resource threshold exceeded'}
            if gated['triggered'] else {}, now)
    state['resource_pressure'] = gated
    return gated


def events(state):
    item = state.get('issues', {}).get('resource:pressure')
    return [e['kind'] for e in item['history']] if item else []


class PressureGateTest(unittest.TestCase):
    def test_short_spike_never_opens_an_issue(self):
        state = {}
        for minute, memory in enumerate([40, 8, 9, 40, 40, 7, 40]):
            tick(state, sample(memory=memory), minute * 60)
        self.assertEqual(events(state), [], 'Spikes shorter than three samples are not pressure')

    def test_sustained_pressure_opens_after_three_samples(self):
        state = {}
        results = [tick(state, sample(memory=8), m * 60)['triggered'] for m in range(4)]
        self.assertEqual(results, [False, False, True, True])
        self.assertEqual(events(state), ['discovered'])
        self.assertTrue(state['resource_pressure']['raw_triggered'])

    def test_hovering_at_threshold_is_one_issue_not_a_flood(self):
        # Observed on a 1 GB node without swap: MemAvailable alternating around 10%
        # gave about 689 resource events per day with a one-minute tick.
        state = {}
        memory = [9, 9, 9] + [12, 9, 14, 8, 11, 9.5, 13, 10] * 180
        for minute, value in enumerate(memory):
            tick(state, sample(memory=value), minute * 60)
        self.assertEqual(events(state), ['discovered'])
        self.assertEqual(state['issues']['resource:pressure']['status'], 'open')

    def test_clears_only_past_the_margin(self):
        state = {}
        for minute in range(3):
            tick(state, sample(memory=8), minute * 60)
        self.assertTrue(tick(state, sample(memory=14), 180)['triggered'], 'Inside the band: still under pressure')
        self.assertFalse(tick(state, sample(memory=16), 240)['triggered'])
        self.assertEqual(events(state), ['discovered', 'verified_solved'])

    def test_disk_and_load_use_their_own_margins(self):
        state = {}
        for minute in range(3):
            tick(state, sample(disk=86), minute * 60)
        self.assertTrue(tick(state, sample(disk=83), 180)['triggered'])
        self.assertFalse(tick(state, sample(disk=81.9), 240)['triggered'])
        state = {}
        for minute in range(3):
            tick(state, sample(load=2.2), minute * 60)
        self.assertTrue(tick(state, sample(load=1.7), 180)['triggered'])
        self.assertFalse(tick(state, sample(load=1.5), 240)['triggered'])

    def test_same_tick_remeasurement_never_adds_a_sample_but_can_clear(self):
        state = {}
        tick(state, sample(memory=8), 0)
        tick(state, sample(memory=8), 60)
        gate_pressure(state, sample(memory=8), CONFIG, 60)
        self.assertFalse(gate_pressure(state, sample(memory=8), CONFIG, 60)['triggered'])
        self.assertTrue(gate_pressure(state, sample(memory=8), CONFIG, 120)['triggered'])
        # Housekeeping within the tick freed enough: pressure clears at once.
        self.assertFalse(gate_pressure(state, sample(memory=30), CONFIG, 120)['triggered'])

    def test_upgrade_keeps_an_already_triggered_condition_open(self):
        state = {'resource_pressure': dict(triggered=True)}
        observe(state, 'resource', {'pressure': 'Configured resource threshold exceeded'}, 0)
        tick(state, sample(memory=9), 60)
        self.assertEqual(events(state), ['discovered'], 'No solve/rediscover pair after the upgrade')

    def test_one_sample_restores_immediate_behaviour(self):
        state = {}
        config = dict(CONFIG, pressure_trigger_samples=1)
        self.assertTrue(gate_pressure(state, sample(memory=8), config, 0)['triggered'])

    def test_invalid_settings_fall_back_to_defaults(self):
        cfg = gate_settings(dict(pressure_trigger_samples='3', disk_clear_margin_percent=-1,
                                 memory_clear_margin_percent=True, load_clear_ratio=5))
        self.assertEqual(cfg['pressure_trigger_samples'], 3)
        self.assertEqual(cfg['disk_clear_margin_percent'], 3)
        self.assertEqual(cfg['memory_clear_margin_percent'], 5)
        self.assertEqual(cfg['load_clear_ratio'], 1.0)
        self.assertEqual(gate_settings(dict(pressure_trigger_samples=0))['pressure_trigger_samples'], 1)


if __name__ == '__main__':
    unittest.main()

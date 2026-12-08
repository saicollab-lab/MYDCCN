import test from 'node:test';
import assert from 'node:assert/strict';
import { TEST_LAB_SCENARIOS, executeScenarioTest } from './testLabScenarios';

test('diagnosticEngine: Scenario 1 - normal TCP handshake correctly detected with 3 packets linked', () => {
  const sc1 = TEST_LAB_SCENARIOS.find((s) => s.id === 'SCENARIO-1-TCP-HANDSHAKE')!;
  const result = executeScenarioTest(sc1);
  assert.equal(result.pass, true, result.observedSummary);
  assert.equal(result.unmatchedExpectations.length, 0);
  assert.ok(result.detectedFindingIds.some((id) => id.startsWith('FIND-TCP-HS-')));
});

test('diagnosticEngine: Scenario 2 - unacknowledged SYN detected with limitation notes', () => {
  const sc2 = TEST_LAB_SCENARIOS.find((s) => s.id === 'SCENARIO-2-TCP-SYN-DROP')!;
  const result = executeScenarioTest(sc2);
  assert.equal(result.pass, true, result.observedSummary);
  assert.ok(result.detectedFindingIds.some((id) => id.startsWith('FIND-TCP-NOSYNACK-')));
});

test('diagnosticEngine: Scenario 3 - DNS resolution paired by TxID and QNAME', () => {
  const sc3 = TEST_LAB_SCENARIOS.find((s) => s.id === 'SCENARIO-3-DNS-RESOLUTION')!;
  const result = executeScenarioTest(sc3);
  assert.equal(result.pass, true, result.observedSummary);
  assert.ok(result.detectedFindingIds.some((id) => id.startsWith('FIND-DNS-OK-')));
});

test('diagnosticEngine: Scenario 4 - DNS unanswered query identified', () => {
  const sc4 = TEST_LAB_SCENARIOS.find((s) => s.id === 'SCENARIO-4-DNS-UNANSWERED')!;
  const result = executeScenarioTest(sc4);
  assert.equal(result.pass, true, result.observedSummary);
  assert.ok(result.detectedFindingIds.some((id) => id.startsWith('FIND-DNS-NORESP-')));
});

test('diagnosticEngine: Scenario 5 - ICMP error decoded', () => {
  const sc5 = TEST_LAB_SCENARIOS.find((s) => s.id === 'SCENARIO-5-ICMP-ERROR')!;
  const result = executeScenarioTest(sc5);
  assert.equal(result.pass, true, result.observedSummary);
  assert.ok(result.detectedFindingIds.some((id) => id.startsWith('FIND-ICMP-UNREACH-')));
});

test('diagnosticEngine: Scenario 6 - Traffic concentration alert triggered', () => {
  const sc6 = TEST_LAB_SCENARIOS.find((s) => s.id === 'SCENARIO-6-TRAFFIC-CONCENTRATION')!;
  const result = executeScenarioTest(sc6);
  assert.equal(result.pass, true, result.observedSummary);
  assert.ok(result.detectedFindingIds.includes('FIND-TRAF-CONC-001'));
});

test('diagnosticEngine: Scenario 7 - Empty / invalid buffer handled gracefully', () => {
  const sc7 = TEST_LAB_SCENARIOS.find((s) => s.id === 'SCENARIO-7-INVALID-EMPTY')!;
  const result = executeScenarioTest(sc7);
  assert.equal(result.pass, true, result.observedSummary);
});

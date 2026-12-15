import { describe, expect, it } from 'vitest';
import { countryName, formatDuration, formatPing, formatRate, formatRelative } from '../src/lib/format';

describe('formatDuration', () => {
  it('formats minutes and hours, never negative', () => {
    expect(formatDuration(0)).toBe('00:00');
    expect(formatDuration(75)).toBe('01:15');
    expect(formatDuration(3661)).toBe('1:01:01');
    expect(formatDuration(-5)).toBe('00:00');
  });
});

describe('formatRate', () => {
  it('picks the unit by magnitude', () => {
    expect(formatRate(1_000_000)).toEqual({ value: '8.0', unit: 'Mb/s' });
    expect(formatRate(125_000_000)).toEqual({ value: '1.00', unit: 'Gb/s' });
    expect(formatRate(500)).toEqual({ value: '4', unit: 'Kb/s' });
    expect(formatRate(50)).toEqual({ value: '400', unit: 'b/s' });
    expect(formatRate(null)).toEqual({ value: '0.0', unit: 'KB/s' });
  });
});

describe('formatPing', () => {
  it('rounds and handles unknown', () => {
    expect(formatPing(23.6)).toBe('24 ms');
    expect(formatPing(null)).toBe('···');
  });
});

describe('formatRelative', () => {
  it('describes recent and old timestamps', () => {
    const now = Date.parse('2025-01-01T12:00:00Z');
    expect(formatRelative(null, now)).toBe('never');
    expect(formatRelative('2025-01-01T11:59:50Z', now)).toBe('10s ago');
    expect(formatRelative('2025-01-01T11:30:00Z', now)).toBe('30m ago');
    expect(formatRelative('2025-01-01T09:00:00Z', now)).toBe('3h ago');
  });
});

describe('countryName', () => {
  it('names the supported locations', () => {
    expect(countryName('sg')).toBe('Singapore');
    expect(countryName('US')).toBe('United States');
    expect(countryName('DE')).toBe('DE');
  });
});

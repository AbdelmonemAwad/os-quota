#!/usr/local/bin/python3
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
#
"""A quota's cycle: when the one a moment falls in began, and when the next begins, in the firewall's
own time zone (System: Settings: General), from the start day the owner chose for the quota:

    day      from 00:00
    week     from 00:00 of its start day: 1 Monday (the default) to 7 Sunday, as ISO 8601 numbers them
    month    from 00:00 of its start day: 1 (the default) to 31 - a month with fewer days starts on its
             last day, so 31 is "the last day of each month" and 30 is the 30th, or the 28th or 29th in
             February

The start of each is found through the calendar - mktime with the summer-time flag left to the zone -
so a day is 23 or 25 hours long where the clocks change, as the owner's clock is.

A cycle is known by spec(): its kind, and its start day where that is not the default - so a cycle
kept from before the start day could be chosen ('day', 'week', 'month') is the same cycle still.
"""

import calendar
import datetime
import time

KINDS = ('day', 'week', 'month')


def _midnight(day):
    """The time a calendar day begins, local time."""
    return int(time.mktime((day.year, day.month, day.day, 0, 0, 0, 0, 0, -1)))


def _clamp(value, low, high, default):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return value if low <= value <= high else default


def _anchor(year, month, day):
    """The month's start day: the day asked for, or the month's last day when it has fewer."""
    return datetime.date(year, month, min(day, calendar.monthrange(year, month)[1]))


def _months(day, n):
    """(year, month) n months from day's."""
    index = day.year * 12 + day.month - 1 + n
    return index // 12, index % 12 + 1


def spec(kind, week_day=1, month_day=1):
    """What a cycle is known by: 'day', 'week', 'week:3', 'month', 'month:15'."""
    week_day = _clamp(week_day, 1, 7, 1)
    month_day = _clamp(month_day, 1, 31, 1)
    if kind == 'week' and week_day != 1:
        return 'week:%d' % week_day
    if kind == 'month' and month_day != 1:
        return 'month:%d' % month_day
    return kind


def start(kind, now, week_day=1, month_day=1):
    """When the cycle of this kind that now falls in began."""
    week_day = _clamp(week_day, 1, 7, 1)
    month_day = _clamp(month_day, 1, 31, 1)
    t = time.localtime(now)
    today = datetime.date(t.tm_year, t.tm_mon, t.tm_mday)
    if kind == 'week':
        today -= datetime.timedelta(days=(today.isoweekday() - week_day) % 7)
    elif kind == 'month':
        this = _anchor(today.year, today.month, month_day)
        today = this if today >= this else _anchor(*_months(today, -1), month_day)
    begin = _midnight(today)
    # A zone whose clocks change at midnight has no 00:00 that day: mktime gives the hour after, and a
    # moment before it still belongs to the cycle before.
    if begin > now:
        return start(kind, begin - 1, week_day, month_day)
    return begin


def end(kind, begin, week_day=1, month_day=1):
    """When the cycle that began at begin ends: the next one's start."""
    month_day = _clamp(month_day, 1, 31, 1)
    t = time.localtime(begin)
    day = datetime.date(t.tm_year, t.tm_mon, t.tm_mday)
    if kind == 'week':
        day += datetime.timedelta(days=7)
    elif kind == 'month':
        day = _anchor(*_months(day, 1), month_day)
    else:
        day += datetime.timedelta(days=1)
    return _midnight(day)


def current(kind, now, week_day=1, month_day=1):
    """(start, end) of the cycle now falls in."""
    begin = start(kind, now, week_day, month_day)
    return begin, end(kind, begin, week_day, month_day)

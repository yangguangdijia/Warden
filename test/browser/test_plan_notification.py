"""Notification destinations are restricted to safe console routes."""
import unittest
from playwright.sync_api import expect

import test_console


class PlanNotificationRouting(unittest.TestCase):
    setUpClass = classmethod(test_console.Console.setUpClass.__func__)
    setUp = test_console.Console.setUp
    respond = test_console.Console.respond
    open = test_console.Console.open
    tearDown = test_console.Console.tearDown
    def test_plan_revision_links_and_rejected_destinations(self):
        links = [
            '/api/v3/plans/plan-1_A?revision=12345678901234567890',
            '#/missions/mission-1', '#/admin/watches/watch-1',
            'https://example.invalid/api/v3/plans/p?revision=1',
            '//example.invalid/api/v3/plans/p?revision=1',
            '/api/v3/plans/p?revision=0', '/api/v3/plans/p?revision=-1',
            '/api/v3/plans/p?revision=1&revision=2',
            '/api/v3/plans/p?revision=1&next=https://example.invalid',
            '/api/v3/plans/p?revision=1#fragment',
            '/api/v3/plans/p?revision=1\n', '/api/v3/plans/p%2Fother?revision=1',
            '/api/v3/plans/p/decisions?revision=1',
            '/api/v3/plans/p?revision=1%22%20onclick=alert(1)',
            '/api/v3/plans/p', '#/plans/p?revision=1',
        ]
        self.answers['/api/notifications'] = {
            'unread': 0,
            'notifications': [dict(id=str(i), title=str(i), body='', link=link, readAt='read')
                              for i, link in enumerate(links)],
        }
        self.open('/notifications')
        notes = self.page.locator('#view article.note')
        expect(notes).to_have_count(len(links))
        expect(notes.nth(0).get_by_role('link', name='打开')).to_have_attribute(
            'href', '#/plans/plan-1_A?revision=12345678901234567890')
        expect(notes.nth(1).get_by_role('link', name='打开')).to_have_attribute('href', '#/missions/mission-1')
        expect(notes.nth(2).get_by_role('link', name='打开')).to_have_attribute('href', '#/admin/watch/watch-1')
        for index in range(3, len(links)):
            expect(notes.nth(index).get_by_role('link', name='打开')).to_have_count(0)

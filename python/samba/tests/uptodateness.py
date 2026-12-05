# Unix SMB/CIFS implementation.
# Tests for samba.uptodateness
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

import samba.tests
from samba.uptodateness import get_utdv_distances, get_utdv_summary

DC1 = "CN=DC1,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=example"
DC2 = "CN=DC2,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=example"
RODC = "CN=RODC,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=example"


class UptodatenessTests(samba.tests.TestCase):

    def setUp(self):
        super().setUp()
        self.dsas = [DC1, DC2, RODC]

        # What each DSA knows: its own highest USN and the cursors of
        # its uptodateness vector. No DSA has a cursor for the RODC.
        self.edges = {
            DC1: {DC1: 100, DC2: 190},
            DC2: {DC2: 200, DC1: 95},
            RODC: {RODC: 50, DC1: 80, DC2: 170},
        }

    def test_all_writable(self):
        """Without the list of RODCs, the RODC is expected as a source"""
        distances = get_utdv_distances(self.edges, self.dsas)
        self.assertEqual(set(distances), set(self.dsas))
        self.assertEqual(distances[DC1], {DC1: 0, DC2: 5, RODC: 20})
        self.assertEqual(distances[RODC], {RODC: 0})

        summary = get_utdv_summary(distances)
        self.assertEqual(summary["failure"], 2)
        self.assertEqual(summary["maximum"], 30)

    def test_rodc(self):
        """An RODC is measured, but not expected as a source"""
        distances = get_utdv_distances(self.edges, self.dsas, {RODC})
        self.assertEqual(distances,
                         {DC1: {DC1: 0, DC2: 5, RODC: 20},
                          DC2: {DC1: 10, DC2: 0, RODC: 30}})

        summary = get_utdv_summary(distances, num_dsas=len(self.dsas))
        self.assertEqual(summary,
                         {"maximum": 30, "median": 15.0, "failure": 0})

    def test_rodc_missing_cursor(self):
        """A writable DSA missing from a vector is still a failure"""
        del self.edges[RODC][DC2]
        distances = get_utdv_distances(self.edges, self.dsas, {RODC})
        summary = get_utdv_summary(distances, num_dsas=len(self.dsas))
        self.assertEqual(summary["failure"], 1)

    def test_filters(self):
        distances = get_utdv_distances(self.edges, self.dsas, {RODC})
        summary = get_utdv_summary(distances,
                                   filters=["maximum"],
                                   num_dsas=len(self.dsas))
        self.assertEqual(summary, {"maximum": 30})

# Unix SMB/CIFS implementation.
# Tests for dbcheck on the Deleted Objects containers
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

import ldb

from samba.tests.dsdb_optional_features import OptionalFeatureTestBase


class DeletedObjectsContainerTests(OptionalFeatureTestBase):
    """dbcheck on the Deleted Objects container of a partition"""

    def dbcheck(self):
        return self.run_command(
            f"samba-tool dbcheck --cross-ncs -H {self.sam_path()}")

    def modify_container(self, attr, value, flag):
        msg = ldb.Message()
        msg.dn = ldb.Dn(self.samdb,
                        f"CN=Deleted Objects,{self.samdb.domain_dn()}")
        msg[attr] = ldb.MessageElement(value, flag, attr)
        self.samdb.modify(msg, ["relax:0", "show_deleted:1"])

    def test_1_no_description(self):
        """Windows has no description on the Deleted Objects containers
        of the DNS partitions, and they replicate to us like that"""
        (result, out, err) = self.dbcheck()
        self.assertEqual(result, 0, f"{out}\n{err}")
        self.assertIn("(0 errors)", out)

        self.modify_container("description", [], ldb.FLAG_MOD_DELETE)

        (result, out, err) = self.dbcheck()
        self.assertEqual(result, 0, f"{out}\n{err}")
        self.assertIn("(0 errors)", out)

    def test_2_not_critical(self):
        """The other attributes are still checked"""
        self.modify_container("isCriticalSystemObject",
                              "FALSE",
                              ldb.FLAG_MOD_REPLACE)

        (result, out, err) = self.dbcheck()
        self.assertNotEqual(result, 0, f"{out}\n{err}")
        self.assertIn("isCriticalSystemObject not present on "
                      "Deleted Objects container", out)
        self.assertIn("(1 errors)", out)

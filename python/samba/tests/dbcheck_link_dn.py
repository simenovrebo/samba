# Unix SMB/CIFS implementation.
# Tests for dbcheck on the stored values of a link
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

from samba import dsdb
from samba.tests.dsdb_optional_features import OptionalFeatureTestBase


class LinkDnStringTests(OptionalFeatureTestBase):
    """dbcheck on links that are not stored as they should be"""

    def dbcheck(self, args=""):
        return self.run_command(
            f"samba-tool dbcheck --cross-ncs {args} -H {self.sam_path()}")

    def stored_member(self, group_dn):
        res = self.samdb.search(base=group_dn,
                                scope=ldb.SCOPE_BASE,
                                attrs=["member"],
                                controls=["extended_dn:1:1",
                                          "reveal_internals:0"])
        self.assertEqual(len(res[0]["member"]), 1)
        return str(res[0]["member"][0])

    def test_incorrect_string(self):
        samdb = self.samdb
        base_dn = samdb.domain_dn()
        user_dn = f"CN=dnstring-user,CN=Users,{base_dn}"
        group_dn = f"CN=dnstring-group,CN=Users,{base_dn}"
        wrong_dn = f"CN=dnstring-other,CN=Users,{base_dn}"

        samdb.add({"dn": user_dn, "objectClass": "user"})
        samdb.add({"dn": group_dn,
                   "objectClass": "group",
                   "member": user_dn})

        old_value = self.stored_member(group_dn)
        self.assertTrue(old_value.endswith(user_dn), old_value)
        new_value = old_value[:-len(user_dn)] + wrong_dn

        # Write the value as it is, like dbcheck does for duplicate links
        msg = ldb.Message()
        msg.dn = ldb.Dn(samdb, group_dn)
        msg["member"] = ldb.MessageElement(new_value,
                                           ldb.FLAG_MOD_REPLACE,
                                           "member")
        raw_replace = dsdb.DSDB_CONTROL_DBCHECK_FIX_DUPLICATE_LINKS
        samdb.modify(msg, [f"local_oid:{raw_replace}:1",
                           f"local_oid:{dsdb.DSDB_CONTROL_DBCHECK}:0"])
        self.assertEqual(self.stored_member(group_dn), new_value)

        (result, out, err) = self.dbcheck()
        self.assertNotEqual(result, 0, f"{out}\n{err}")
        self.assertIn("incorrect DN string component for member", out)
        self.assertIn("(1 errors)", out)

        (result, out, err) = self.dbcheck("--fix --yes")
        self.assertIn("Fixed incorrect DN string on attribute member", out)

        (result, out, err) = self.dbcheck()
        self.assertEqual(result, 0, f"{out}\n{err}")
        self.assertIn("(0 errors)", out)
        self.assertTrue(self.stored_member(group_dn).endswith(user_dn))

    def test_unsorted_links(self):
        """The values of a link are stored in the order of the GUIDs of
        their targets, and are searched like that"""
        samdb = self.samdb
        base_dn = samdb.domain_dn()
        group_dn = f"CN=unsorted-group,CN=Users,{base_dn}"
        user_dns = [f"CN=unsorted-user{i},CN=Users,{base_dn}"
                    for i in range(3)]

        for user_dn in user_dns:
            samdb.add({"dn": user_dn, "objectClass": "user"})
        samdb.add({"dn": group_dn,
                   "objectClass": "group",
                   "member": user_dns})

        (result, out, err) = self.dbcheck()
        self.assertEqual(result, 0, f"{out}\n{err}")
        self.assertIn("(0 errors)", out)

        res = samdb.search(base=group_dn,
                           scope=ldb.SCOPE_BASE,
                           attrs=["member"],
                           controls=["extended_dn:1:1",
                                     "reveal_internals:0"])
        sorted_values = [str(v) for v in res[0]["member"]]
        self.assertEqual(len(sorted_values), 3)
        unsorted_values = list(reversed(sorted_values))

        msg = ldb.Message()
        msg.dn = ldb.Dn(samdb, group_dn)
        msg["member"] = ldb.MessageElement(unsorted_values,
                                           ldb.FLAG_MOD_REPLACE,
                                           "member")
        raw_replace = dsdb.DSDB_CONTROL_DBCHECK_FIX_DUPLICATE_LINKS
        samdb.modify(msg, [f"local_oid:{raw_replace}:1",
                           f"local_oid:{dsdb.DSDB_CONTROL_DBCHECK}:0"])

        usn_before = samdb.search(base="", scope=ldb.SCOPE_BASE,
                                  attrs=["highestCommittedUSN"])

        (result, out, err) = self.dbcheck()
        self.assertNotEqual(result, 0, f"{out}\n{err}")
        self.assertIn("Unsorted forward link values for attribute "
                      "'member'", out)
        self.assertIn("(1 errors)", out)

        (result, out, err) = self.dbcheck("--fix --yes")
        self.assertIn("Sorted the links in attribute 'member'", out)

        (result, out, err) = self.dbcheck()
        self.assertEqual(result, 0, f"{out}\n{err}")
        self.assertIn("(0 errors)", out)

        res = samdb.search(base=group_dn,
                           scope=ldb.SCOPE_BASE,
                           attrs=["member"],
                           controls=["extended_dn:1:1",
                                     "reveal_internals:0"])
        self.assertEqual([str(v) for v in res[0]["member"]], sorted_values)

        # Nothing to replicate: the values are the same
        usn_after = samdb.search(base="", scope=ldb.SCOPE_BASE,
                                 attrs=["highestCommittedUSN"])
        self.assertEqual(str(usn_after[0]["highestCommittedUSN"][0]),
                         str(usn_before[0]["highestCommittedUSN"][0]))

# Unix SMB/CIFS implementation. Tests for "ad dc value limit"
# Copyright (C) Simen Øvrebø 2026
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

"""Tests for "ad dc value limit": the Windows-like limit on the number
of values in the non-linked multi-valued attributes of an object,
against a local provision"""

import ldb
from samba.tests import delete_force
from samba.tests.dsdb_optional_features import (OptionalFeatureTestBase,
                                                PAGES_32K_GUID)

LIMIT_8K = 1200
LIMIT_32K = 3200


class ValueLimitTestBase(OptionalFeatureTestBase):

    def setUp(self):
        super().setUp()
        self.ou = f"OU=valuelimit,{self.samdb.domain_dn()}"
        delete_force(self.samdb, self.ou, controls=["tree_delete:1"])
        self.samdb.add({"dn": self.ou,
                        "objectclass": "organizationalUnit"})
        self.addCleanup(self.cleanup_ou)

    def cleanup_ou(self):
        samdb = self.connect()
        delete_force(samdb, self.ou, controls=["tree_delete:1"])

    def set_limit(self, value):
        self.lp.set("ad dc value limit", value)
        self.samdb = self.connect()

    def user_dn(self, name):
        return f"CN={name},{self.ou}"

    def add_user(self, name, values, controls=None):
        """A user with values in otherTelephone (objectClass has
        another 4 values)"""
        msg = {"dn": self.user_dn(name),
               "objectclass": "user",
               "sAMAccountName": name}
        if values:
            msg["otherTelephone"] = [f"+47 {i:08d}" for i in range(values)]
        self.samdb.add(msg, controls=controls)

    def modify(self, name, attr, flag, values):
        msg = ldb.Message()
        msg.dn = ldb.Dn(self.samdb, self.user_dn(name))
        msg[attr] = ldb.MessageElement(values, flag, attr)
        self.samdb.modify(msg)

    def add_values(self, name, attr, start, count):
        self.modify(name, attr, ldb.FLAG_MOD_ADD,
                    [f"{attr} {i:08d}" for i in range(start, start + count)])

    def count(self, name):
        res = self.samdb.search(base=self.user_dn(name),
                                scope=ldb.SCOPE_BASE,
                                attrs=["otherTelephone", "carLicense"])
        return (len(res[0].get("otherTelephone", [])) +
                len(res[0].get("carLicense", [])))

    def assert_limit_exceeded(self, func, *args, **kwargs):
        with self.assertRaises(ldb.LdbError) as e:
            func(*args, **kwargs)
        num, estr = e.exception.args
        self.assertEqual(num, ldb.ERR_ADMIN_LIMIT_EXCEEDED, estr)
        self.assertIn("ad dc value limit", estr)


class ValueLimitTests(ValueLimitTestBase):
    provision_args = ("--base-schema=2025 "
                      "--function-level=2016 "
                      "--option='ad dc functional level = 2025'")

    def test_no_limit_by_default(self):
        self.assertEqual(self.lp.get("ad dc value limit"), "no")
        self.add_user("big", 4000)
        self.add_values("big", "carLicense", 0, 100)
        self.assertEqual(self.count("big"), 4100)

    def test_8k_add(self):
        self.set_limit("8k")
        self.add_user("under", LIMIT_8K - 4)
        self.assert_limit_exceeded(self.add_user, "over", LIMIT_8K - 3)

    def test_8k_modify(self):
        self.set_limit("8k")
        self.add_user("u", LIMIT_8K - 14)
        self.add_values("u", "otherTelephone", 10000, 10)
        self.assert_limit_exceeded(self.add_values,
                                   "u", "otherTelephone", 20000, 1)
        self.assertEqual(self.count("u"), LIMIT_8K - 4)

    def test_8k_per_object(self):
        """The limit counts all non-linked multi-valued attributes"""
        self.set_limit("8k")
        self.add_user("u", 700)
        self.add_values("u", "carLicense", 0, LIMIT_8K - 704)
        self.assert_limit_exceeded(self.add_values,
                                   "u", "carLicense", 10000, 1)

    def test_32k(self):
        self.set_limit("32k")
        self.add_user("under", LIMIT_32K - 4)
        self.assert_limit_exceeded(self.add_user, "over", LIMIT_32K - 3)

    def test_auto_without_32k_pages(self):
        self.set_limit("auto")
        self.add_user("under", LIMIT_8K - 4)
        self.assert_limit_exceeded(self.add_user, "over", LIMIT_8K - 3)

    def test_relax(self):
        self.set_limit("8k")
        self.add_user("relaxed", 2000, controls=["relax:0"])
        self.assertEqual(self.count("relaxed"), 2000)

    def test_object_beyond_limit(self):
        """An object beyond the limit can still be changed, as long as
        it does not get larger"""
        self.add_user("big", 2000)
        self.add_values("big", "carLicense", 0, 3)
        self.set_limit("8k")

        self.assert_limit_exceeded(self.add_values,
                                   "big", "carLicense", 10, 1)

        # Single-valued attributes are not counted
        self.modify("big", "displayName", ldb.FLAG_MOD_REPLACE, ["x"])

        # Replace without growing
        self.modify("big", "carLicense", ldb.FLAG_MOD_REPLACE, ["c"])
        self.assert_limit_exceeded(self.modify, "big", "carLicense",
                                   ldb.FLAG_MOD_REPLACE,
                                   ["d", "e", "f", "g"])

        # Making it smaller
        self.modify("big", "otherTelephone", ldb.FLAG_MOD_DELETE,
                    [f"+47 {i:08d}" for i in range(500)])
        self.assertEqual(self.count("big"), 1501)

        # Still beyond the limit
        self.assert_limit_exceeded(self.add_values,
                                   "big", "carLicense", 0, 1)

        self.modify("big", "otherTelephone", ldb.FLAG_MOD_DELETE,
                    [f"+47 {i:08d}" for i in range(500, 1000)])
        self.add_values("big", "carLicense", 0, 10)
        self.assertEqual(self.count("big"), 1011)


class ValueLimit32kPagesTests(ValueLimitTestBase):
    """auto with the database 32k pages optional feature, which can't be
    disabled again, so this has its own provision"""

    provision_args = ("--base-schema=2025 "
                      "--function-level=2025 "
                      "--option='ad dc functional level = 2025'")

    def test_auto_with_32k_pages(self):
        self.lp.set("ad dc functional level", "2025")
        self.enable(self.partitions_dn(), PAGES_32K_GUID)

        # A Windows DC enabling the feature only sets it on CN=Partitions
        # and its own nTDSDSA object, not on ours
        msg = ldb.Message()
        msg.dn = ldb.Dn(self.samdb, self.samdb.get_dsServiceName())
        msg["msDS-EnabledFeature"] = ldb.MessageElement(
            [], ldb.FLAG_MOD_DELETE, "msDS-EnabledFeature")
        self.samdb.modify(msg, controls=["relax:0"])

        self.set_limit("auto")
        self.add_user("under", LIMIT_32K - 4)
        self.assert_limit_exceeded(self.add_user, "over", LIMIT_32K - 3)


class ValueLimitProvisionTests(ValueLimitTestBase):
    """Provision with "ad dc value limit = auto", when there is no
    CN=Partitions yet"""

    provision_args = "--option='ad dc value limit = auto'"

    def test_provision_with_auto(self):
        self.assertEqual(self.lp.get("ad dc value limit"), "auto")
        self.add_user("under", LIMIT_8K - 4)
        self.assert_limit_exceeded(self.add_user, "over", LIMIT_8K - 3)


if __name__ == "__main__":
    import unittest
    unittest.main()

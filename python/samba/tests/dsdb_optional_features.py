# Unix SMB/CIFS implementation. Tests for optional features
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

"""Tests for enableOptionalFeature (MS-ADTS 3.1.1.3.3.28 and 3.1.1.9)
against a local provision, with the system session"""

import os
import shutil
import tempfile

import ldb
from samba import dsdb
from samba.auth import system_session
from samba.credentials import Credentials
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.tests.samba_tool.base import SambaToolCmdTest

RECYCLE_BIN_GUID = "766ddcd8-acd0-445e-f3b9-a7f9b6744f2a"
PAGES_32K_GUID = "52982ac6-1e73-754f-ae24-73ae2775aab8"


class OptionalFeatureTestBase(SambaToolCmdTest):
    provision_args = ""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.classtempdir = tempfile.mkdtemp()
        cls.tempsambadir = os.path.join(cls.classtempdir, "samba")

        command = (
            "samba-tool domain provision "
            "--realm=foo.example.com "
            "--domain=FOO "
            f"--targetdir={cls.tempsambadir} "
            "--use-ntvfs "
            f"{cls.provision_args}"
        )

        (result, out, err) = cls.run_command(command)
        if result != 0:
            raise AssertionError(f"provision failed: {out}\n{err}")

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        shutil.rmtree(cls.classtempdir)

    def setUp(self):
        super().setUp()
        path = os.path.join(self.tempsambadir, "etc/smb.conf")
        self.lp = LoadParm(filename_for_non_global_lp=path)
        self.creds = Credentials()
        self.creds.guess(self.lp)
        self.samdb = self.connect()

    def connect(self):
        """A new connection, which reads the functional levels again"""
        return SamDB(session_info=system_session(),
                     credentials=self.creds,
                     lp=self.lp)

    def partitions_dn(self):
        return f"CN=Partitions,{self.samdb.get_config_basedn()}"

    def feature_dn(self, name):
        return (f"CN={name},CN=Optional Features,CN=Directory Service,"
                f"CN=Windows NT,CN=Services,{self.samdb.get_config_basedn()}")

    def enable(self, scope_dn, guid):
        msg = ldb.Message()
        msg.dn = ldb.Dn(self.samdb, "")
        msg["enableOptionalFeature"] = ldb.MessageElement(
            f"{scope_dn}:{guid}",
            ldb.FLAG_MOD_ADD,
            "enableOptionalFeature")
        self.samdb.modify(msg)

    def assert_enable_fails(self, scope_dn, guid, error, text):
        with self.assertRaises(ldb.LdbError) as e:
            self.enable(scope_dn, guid)
        num, estr = e.exception.args
        self.assertEqual(num, error, estr)
        self.assertIn(text, estr)

    def enabled_features(self, dn):
        res = self.samdb.search(base=dn,
                                scope=ldb.SCOPE_BASE,
                                attrs=["msDS-EnabledFeature"])
        return [str(v).lower()
                for v in res[0].get("msDS-EnabledFeature", [])]

    def set_level(self, dn, level):
        msg = ldb.Message()
        msg.dn = ldb.Dn(self.samdb, dn)
        msg["msDS-Behavior-Version"] = ldb.MessageElement(
            str(level), ldb.FLAG_MOD_REPLACE, "msDS-Behavior-Version")
        self.samdb.modify(msg)


class RecycleBinForestLevelTests(OptionalFeatureTestBase):
    """The Recycle Bin needs forest level 2008 R2, not domain level"""

    provision_args = "--function-level=2008"

    def test_domain_2008r2_forest_2008(self):
        self.set_level(self.samdb.domain_dn(),
                       dsdb.DS_DOMAIN_FUNCTION_2008_R2)
        self.samdb = self.connect()

        self.assert_enable_fails(self.partitions_dn(),
                                 RECYCLE_BIN_GUID,
                                 ldb.ERR_UNWILLING_TO_PERFORM,
                                 "Forest functional level must be at least")
        self.assertEqual(self.enabled_features(self.partitions_dn()), [])


class Database32kPagesTests(OptionalFeatureTestBase):
    """The database 32K pages optional feature (MS-ADTS 3.1.1.9.3)

    The tests run in the order of their names and build on each
    other, as the feature can't be disabled once it is enabled.
    """

    provision_args = ("--base-schema=2025 "
                      "--function-level=2016 "
                      "--option='ad dc functional level = 2025'")

    def setUp(self):
        super().setUp()
        self.lp.set("ad dc functional level", "2025")
        self.ntds_dn = self.samdb.get_dsServiceName()
        self.feature = self.feature_dn("Database 32k Pages Feature").lower()

    def page_size(self):
        res = self.samdb.search(base=self.ntds_dn,
                                scope=ldb.SCOPE_BASE,
                                attrs=["msDS-JetDBPageSize"])
        if "msDS-JetDBPageSize" not in res[0]:
            return None
        return int(res[0]["msDS-JetDBPageSize"][0])

    def assert_not_enabled(self):
        self.assertNotIn(self.feature,
                         self.enabled_features(self.partitions_dn()))
        self.assertNotIn(self.feature, self.enabled_features(self.ntds_dn))

    def test_00_page_size(self):
        # The provision does not write it, the DC does on startup
        self.assertIsNone(self.page_size())

        dsdb.check_and_update_fl(self.samdb, self.lp)
        self.assertEqual(self.page_size(), 32768)

        # Below level 2025 the DC does not advertise it
        self.lp.set("ad dc functional level", "2016")
        dsdb.check_and_update_fl(self.samdb, self.lp)
        self.assertIsNone(self.page_size())

        self.lp.set("ad dc functional level", "2025")
        dsdb.check_and_update_fl(self.samdb, self.lp)
        self.assertEqual(self.page_size(), 32768)

        # It is also written if the DC level does not change
        msg = ldb.Message()
        msg.dn = ldb.Dn(self.samdb, self.ntds_dn)
        msg["msDS-JetDBPageSize"] = ldb.MessageElement(
            [], ldb.FLAG_MOD_DELETE, "msDS-JetDBPageSize")
        self.samdb.modify(msg)
        self.assertIsNone(self.page_size())
        dsdb.check_and_update_fl(self.samdb, self.lp)
        self.assertEqual(self.page_size(), 32768)

    def test_10_valid_fsmos(self):
        """This DC holds all FSMO roles"""
        res = self.samdb.search(base="",
                                scope=ldb.SCOPE_BASE,
                                attrs=["validFSMOs"])
        fsmos = [str(v).lower() for v in res[0]["validFSMOs"]]
        self.assertIn(self.partitions_dn().lower(), fsmos)
        self.assertIn(str(self.samdb.get_schema_basedn()).lower(), fsmos)
        self.assertIn(str(self.samdb.domain_dn()).lower(), fsmos)

    def test_20_forest_2016(self):
        self.assert_enable_fails(self.partitions_dn(),
                                 PAGES_32K_GUID,
                                 ldb.ERR_UNWILLING_TO_PERFORM,
                                 "Forest functional level must be at least")
        self.assert_not_enabled()

    def test_30_domain_2025_forest_2016(self):
        self.set_level(self.samdb.domain_dn(), dsdb.DS_DOMAIN_FUNCTION_2025)
        self.samdb = self.connect()

        self.assert_enable_fails(self.partitions_dn(),
                                 PAGES_32K_GUID,
                                 ldb.ERR_UNWILLING_TO_PERFORM,
                                 "Forest functional level must be at least")
        self.assert_not_enabled()

    def test_40_raise_forest(self):
        self.set_level(self.partitions_dn(), dsdb.DS_DOMAIN_FUNCTION_2025)
        self.samdb = self.connect()
        res = self.samdb.search(base="",
                                scope=ldb.SCOPE_BASE,
                                attrs=["forestFunctionality"])
        self.assertEqual(int(res[0]["forestFunctionality"][0]),
                         dsdb.DS_DOMAIN_FUNCTION_2025)

    def test_50_page_size_missing(self):
        msg = ldb.Message()
        msg.dn = ldb.Dn(self.samdb, self.ntds_dn)
        msg["msDS-JetDBPageSize"] = ldb.MessageElement(
            [], ldb.FLAG_MOD_DELETE, "msDS-JetDBPageSize")
        self.samdb.modify(msg)
        self.addCleanup(dsdb.check_and_update_fl, self.samdb, self.lp)

        self.assert_enable_fails(self.partitions_dn(),
                                 PAGES_32K_GUID,
                                 ldb.ERR_UNWILLING_TO_PERFORM,
                                 "does not advertise 32K pages")
        self.assert_not_enabled()

    def test_60_not_forest_scope(self):
        self.assertEqual(self.page_size(), 32768)
        for scope in [self.samdb.domain_dn(), self.ntds_dn]:
            self.assert_enable_fails(scope,
                                     PAGES_32K_GUID,
                                     ldb.ERR_UNWILLING_TO_PERFORM,
                                     "can only be enabled forest-wide")

        missing = f"CN=missing,{self.partitions_dn()}"
        self.assert_enable_fails(missing,
                                 PAGES_32K_GUID,
                                 ldb.ERR_OPERATIONS_ERROR,
                                 "does not exist")
        self.assert_not_enabled()

    def test_70_enable(self):
        self.assertEqual(self.page_size(), 32768)
        self.enable(self.partitions_dn(), PAGES_32K_GUID)

        self.assertIn(self.feature,
                      self.enabled_features(self.partitions_dn()))
        self.assertIn(self.feature, self.enabled_features(self.ntds_dn))

        res = self.samdb.search(base=self.feature,
                                scope=ldb.SCOPE_BASE,
                                attrs=["msDS-EnabledFeatureBL"])
        backlinks = [str(v).lower()
                     for v in res[0]["msDS-EnabledFeatureBL"]]
        self.assertIn(self.partitions_dn().lower(), backlinks)
        self.assertIn(str(self.ntds_dn).lower(), backlinks)

        self.assert_enable_fails(self.partitions_dn(),
                                 PAGES_32K_GUID,
                                 ldb.ERR_ATTRIBUTE_OR_VALUE_EXISTS,
                                 "")

    def test_80_many_values(self):
        """More values in a non-linked attribute than a Windows DC with
        32K pages can store (about 3200)
        """
        dn = f"CN=32k-pages-test,CN=Users,{self.samdb.domain_dn()}"
        values = [str(i) for i in range(4000)]
        self.samdb.add({"dn": dn,
                        "objectClass": "contact",
                        "otherTelephone": values})
        self.addCleanup(self.samdb.delete, dn)

        res = self.samdb.search(base=dn,
                                scope=ldb.SCOPE_BASE,
                                attrs=["otherTelephone"])
        self.assertEqual(sorted(str(v) for v in res[0]["otherTelephone"]),
                         sorted(values))


if __name__ == "__main__":
    import unittest
    unittest.main()

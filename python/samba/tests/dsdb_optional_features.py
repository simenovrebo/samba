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
from samba import auth, dsdb
from samba.dcerpc import misc
from samba.ndr import ndr_unpack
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

    def sam_path(self):
        return os.path.join(self.tempsambadir, "private", "sam.ldb")

    def connect(self, session_info=None):
        """A new connection, which reads the functional levels again"""
        if session_info is None:
            session_info = system_session()
        return SamDB(url=self.sam_path(),
                     session_info=session_info,
                     credentials=self.creds,
                     lp=self.lp,
                     global_schema=False)

    def user_session(self, dn):
        flags = (auth.AUTH_SESSION_INFO_DEFAULT_GROUPS |
                 auth.AUTH_SESSION_INFO_AUTHENTICATED |
                 auth.AUTH_SESSION_INFO_SIMPLE_PRIVILEGES)
        return auth.user_session(self.samdb, lp_ctx=self.lp, dn=dn,
                                 session_info_flags=flags)

    def admin_session(self):
        """Administrator is a member of Enterprise Admins"""
        sid = self.samdb.get_domain_sid()
        return self.user_session(f"<SID={sid}-500>")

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


class RecycleBinEnabledElsewhereTests(OptionalFeatureTestBase):
    """The Recycle Bin enabled on another DC, which sets it only on
    CN=Partitions and its own nTDSDSA object (MS-ADTS 3.1.1.9.1), not on
    ours

    The tests run in the order of their names and build on each
    other, as the feature can't be disabled once it is enabled.
    """

    provision_args = "--function-level=2008_R2"

    def enable_elsewhere(self, samdb):
        self.enable(self.partitions_dn(), RECYCLE_BIN_GUID)
        msg = ldb.Message()
        msg.dn = ldb.Dn(samdb, samdb.get_dsServiceName())
        msg["msDS-EnabledFeature"] = ldb.MessageElement(
            [], ldb.FLAG_MOD_DELETE, "msDS-EnabledFeature")
        samdb.modify(msg, controls=["relax:0"])
        self.assertEqual(self.enabled_features(msg.dn), [])

    def add_and_delete(self, samdb, name):
        dn = f"CN={name},CN=Users,{samdb.domain_dn()}"
        samdb.add({"dn": dn,
                   "objectclass": "user",
                   "sAMAccountName": name,
                   "description": "kept in the recycle bin"})
        res = samdb.search(base=dn, scope=ldb.SCOPE_BASE,
                           attrs=["objectGUID"])
        guid = str(ndr_unpack(misc.GUID, res[0]["objectGUID"][0]))
        samdb.delete(dn)
        return guid

    def find_deleted(self, samdb, guid, controls):
        res = samdb.search(base=samdb.domain_dn(),
                           scope=ldb.SCOPE_SUBTREE,
                           expression=f"(objectGUID={guid})",
                           attrs=["isDeleted", "isRecycled",
                                  "description", "msDS-LastKnownRDN"],
                           controls=controls)
        return res

    def test_1_open_connection(self):
        """A connection opened before the feature was enabled sees it
        in its next transaction"""
        samdb = self.samdb
        old = self.add_and_delete(samdb, "rbold")
        res = self.find_deleted(samdb, old, ["show_deleted:1"])
        self.assertEqual(len(res), 1)
        self.assertEqual(str(res[0]["isRecycled"][0]), "TRUE")

        self.samdb = self.connect()
        self.enable_elsewhere(self.samdb)

        new = self.add_and_delete(samdb, "rbnew")
        res = self.find_deleted(samdb, new, ["show_deleted:1"])
        self.assertEqual(len(res), 1)
        self.assertNotIn("isRecycled", res[0])

        # The recycled object is now hidden without show_recycled
        res = self.find_deleted(samdb, old, ["show_deleted:1"])
        self.assertEqual(len(res), 0)
        res = self.find_deleted(samdb, old, ["show_recycled:1"])
        self.assertEqual(len(res), 1)

    def test_2_delete_keeps_attributes(self):
        guid = self.add_and_delete(self.samdb, "rbuser")
        res = self.find_deleted(self.samdb, guid, ["show_deleted:1"])
        self.assertEqual(len(res), 1)
        self.assertEqual(str(res[0]["isDeleted"][0]), "TRUE")
        self.assertNotIn("isRecycled", res[0])
        self.assertEqual(str(res[0]["description"][0]),
                         "kept in the recycle bin")
        self.assertEqual(str(res[0]["msDS-LastKnownRDN"][0]), "rbuser")


    def test_3_undelete(self):
        """A deleted-object has no isRecycled to remove on undeletion"""
        user = f"CN=rbundel,CN=Users,{self.samdb.domain_dn()}"
        guid = self.add_and_delete(self.samdb, "rbundel")
        res = self.find_deleted(self.samdb, guid, ["show_deleted:1"])
        self.assertNotIn("isRecycled", res[0])

        msg = ldb.Message()
        msg.dn = res[0].dn
        msg["isDeleted"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE,
                                              "isDeleted")
        msg["distinguishedName"] = ldb.MessageElement(
            [user], ldb.FLAG_MOD_REPLACE, "distinguishedName")
        self.samdb.modify(msg, ["show_deleted:1"])

        res = self.samdb.search(base=user, scope=ldb.SCOPE_BASE,
                                attrs=["description", "isDeleted"])
        self.assertNotIn("isDeleted", res[0])
        self.assertEqual(str(res[0]["description"][0]),
                         "kept in the recycle bin")

        group = f"CN=rbundelgroup,CN=Users,{self.samdb.domain_dn()}"
        self.samdb.add({"dn": group,
                        "objectclass": "group",
                        "sAMAccountName": "rbundelgroup",
                        "adminCount": "1"})
        self.samdb.add_remove_group_members("rbundelgroup", ["rbundel"],
                                            add_members_operation=True)
        res = self.samdb.search(base=group, scope=ldb.SCOPE_BASE,
                                attrs=["objectGUID"])
        guid = str(ndr_unpack(misc.GUID, res[0]["objectGUID"][0]))
        self.samdb.delete(group)
        res = self.find_deleted(self.samdb, guid, ["show_deleted:1"])

        msg = ldb.Message()
        msg.dn = res[0].dn
        msg["isDeleted"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE,
                                              "isDeleted")
        msg["distinguishedName"] = ldb.MessageElement(
            [group], ldb.FLAG_MOD_REPLACE, "distinguishedName")
        self.samdb.modify(msg, ["show_deleted:1"])

        res = self.samdb.search(base=group, scope=ldb.SCOPE_BASE,
                                attrs=["adminCount", "member"])
        self.assertEqual(str(res[0]["adminCount"][0]), "1")
        self.assertEqual([str(ldb.Dn(self.samdb, str(m))).lower()
                          for m in res[0]["member"]], [user.lower()])

    def test_4_dbcheck_deleted_object_links(self):
        """Deleted-objects keep their links between them, which dbcheck
        must not report"""
        domain_dn = self.samdb.domain_dn()
        group = f"CN=rbgroup,CN=Users,{domain_dn}"
        user = f"CN=rbmember,CN=Users,{domain_dn}"
        self.samdb.add({"dn": group,
                        "objectclass": "group",
                        "sAMAccountName": "rbgroup"})
        self.samdb.add({"dn": user,
                        "objectclass": "user",
                        "sAMAccountName": "rbmember"})
        self.samdb.add_remove_group_members("rbgroup", ["rbmember"],
                                            add_members_operation=True)

        # A live group with a deleted member
        self.samdb.delete(user)
        self.assert_dbcheck_clean()

        # Both deleted
        self.samdb.delete(group)
        self.assert_dbcheck_clean()

    def link_search(self, expression, controls=None, attrs=None):
        return self.samdb.search(base=self.samdb.domain_dn(),
                                 scope=ldb.SCOPE_SUBTREE,
                                 expression=expression,
                                 attrs=attrs or ["cn"],
                                 controls=controls or [])

    def assert_found(self, expression, names, controls=None):
        res = self.link_search(expression, controls)
        found = sorted(str(m["cn"][0]).split("\n")[0] for m in res)
        self.assertEqual(found, sorted(names),
                         f"{expression} with {controls}")

    def link_names(self, expression, attr, controls=None):
        res = self.link_search(expression, controls, [attr])
        self.assertEqual(len(res), 1, f"{expression} with {controls}")
        if attr not in res[0]:
            return []
        dns = [ldb.Dn(self.samdb, str(v)) for v in res[0][attr]]
        return sorted(dn.get_rdn_value().split("\n")[0] for dn in dns)

    def test_5_deactivated_links(self):
        """Links to and from deleted-objects are only visible with
        LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID, in the attributes and in
        the filter (MS-ADTS 3.1.1.3.4.1.25), as measured on Windows
        Server 2025"""
        samdb = self.samdb
        domain_dn = samdb.domain_dn()
        group = f"CN=lnkgroup,CN=Users,{domain_dn}"
        gone = f"CN=lnkgone,CN=Users,{domain_dn}"
        show_del = ["show_deleted:1"]
        show_links = ["show_deactivated_link:1"]
        show_both = show_del + show_links

        res = samdb.search(base="", scope=ldb.SCOPE_BASE,
                           attrs=["supportedControl"])
        self.assertIn("1.2.840.113556.1.4.2065",
                      [str(c) for c in res[0]["supportedControl"]])

        samdb.add({"dn": group,
                   "objectclass": "group",
                   "sAMAccountName": "lnkgroup"})
        samdb.add({"dn": f"CN=lnkonly,CN=Users,{domain_dn}",
                   "objectclass": "group",
                   "sAMAccountName": "lnkonly"})
        for name in ["lnklive", "lnkgone"]:
            samdb.add({"dn": f"CN={name},CN=Users,{domain_dn}",
                       "objectclass": "user",
                       "sAMAccountName": name})
        samdb.add_remove_group_members("lnkgroup", ["lnklive", "lnkgone"],
                                       add_members_operation=True)
        samdb.add_remove_group_members("lnkonly", ["lnkgone"],
                                       add_members_operation=True)
        res = samdb.search(base=gone, scope=ldb.SCOPE_BASE,
                           attrs=["objectGUID"])
        guid = str(ndr_unpack(misc.GUID, res[0]["objectGUID"][0]))
        samdb.delete(gone)

        res = samdb.search(base=f"<GUID={guid}>", scope=ldb.SCOPE_BASE,
                           attrs=[], controls=show_del)
        deleted_dn = ldb.binary_encode(str(res[0].dn))

        is_group = "(cn=lnkgroup)"
        is_gone = f"(objectGUID={guid})"
        by_guid = f"(member=<GUID={guid}>)"
        by_dn = f"(member={deleted_dn})"
        of_group = f"(memberOf={group})"

        # The values
        self.assertEqual(self.link_names(is_group, "member"), ["lnklive"])
        self.assertEqual(self.link_names(is_group, "member", show_del),
                         ["lnklive"])
        self.assertEqual(self.link_names(is_group, "member", show_links),
                         ["lnkgone", "lnklive"])
        self.assertEqual(self.link_names(is_group, "member",
                                         ["reveal_internals:0"]),
                         ["lnkgone", "lnklive"])
        self.assertEqual(self.link_names("(cn=lnkonly)", "member"), [])
        self.assertEqual(self.link_names(is_gone, "memberOf", show_del), [])
        self.assertEqual(self.link_names(is_gone, "memberOf", show_both),
                         ["lnkgroup", "lnkonly"])

        # The filter
        for controls in ([], show_del):
            self.assert_found(by_guid, [], controls)
            self.assert_found(by_dn, [], controls)
            self.assert_found(f"(&{is_group}(!{by_guid}))", ["lnkgroup"],
                              controls)
            self.assert_found(f"(&{is_group}(!{by_dn}))", ["lnkgroup"],
                              controls)
            self.assert_found(of_group, ["lnklive"], controls)
            self.assert_found("(&(cn=lnkonly)(member=*))", [], controls)
            self.assert_found("(&(cn=lnkonly)(!(member=*)))", ["lnkonly"],
                              controls)
        self.assert_found(f"(&{is_gone}(memberOf=*))", [], show_del)
        self.assert_found(f"(&{is_gone}(!(memberOf=*)))", ["lnkgone"],
                          show_del)

        self.assert_found(by_guid, ["lnkgroup", "lnkonly"], show_links)
        self.assert_found(by_dn, ["lnkgroup", "lnkonly"], show_links)
        self.assert_found(f"(&{is_group}(!{by_guid}))", [], show_links)
        self.assert_found("(&(cn=lnkonly)(member=*))", ["lnkonly"],
                          show_links)
        self.assert_found(of_group, ["lnklive"], show_links)
        self.assert_found(of_group, ["lnkgone", "lnklive"], show_both)
        self.assert_found(f"(&{is_gone}(memberOf=*))", ["lnkgone"],
                          show_both)
        self.assert_found(f"(&{is_gone}(!(memberOf=*)))", [], show_both)

        # Only the requested attributes are returned
        res = self.link_search(f"(&{is_group}(!{by_guid}))")
        self.assertEqual(len(res), 1)
        self.assertEqual([k for k in res[0].keys() if k != "dn"], ["cn"])
        res = self.link_search(f"(&(member=*){is_group})", attrs=["member"])
        self.assertEqual([k for k in res[0].keys() if k != "dn"],
                         ["member"])
        self.assertEqual(len(res[0]["member"]), 1)

        self.assert_dbcheck_clean()

        # The links are visible again once the object is undeleted
        res = samdb.search(base=f"<GUID={guid}>", scope=ldb.SCOPE_BASE,
                           attrs=[], controls=show_del)
        msg = ldb.Message()
        msg.dn = res[0].dn
        msg["isDeleted"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE,
                                              "isDeleted")
        msg["distinguishedName"] = ldb.MessageElement(
            [gone], ldb.FLAG_MOD_REPLACE, "distinguishedName")
        samdb.modify(msg, ["show_deleted:1"])

        self.assertEqual(self.link_names(is_group, "member"),
                         ["lnkgone", "lnklive"])
        self.assertEqual(self.link_names("(cn=lnkgone)", "memberOf"),
                         ["lnkgroup", "lnkonly"])
        self.assert_found(by_guid, ["lnkgroup", "lnkonly"])
        self.assert_found(of_group, ["lnkgone", "lnklive"])
        self.assert_dbcheck_clean()

    def test_6_enable_from_replication(self):
        """Replication from a DC with the Recycle Bin enabled adds it to
        our nTDSDSA object too (EnableRecycleBin() in MS-DRSR
        4.1.10.6.2)"""
        ntds_dn = self.samdb.get_dsServiceName()
        feature = self.feature_dn("Recycle Bin Feature").lower()
        self.assertEqual(self.enabled_features(self.partitions_dn()),
                         [feature])
        self.assertEqual(self.enabled_features(ntds_dn), [])
        self.assertFalse(dsdb._dsdb_dsa_recyclebin_enabled(self.samdb))

        for _ in range(2):
            dsdb._dsdb_dsa_enable_recyclebin(self.samdb)
            self.assertTrue(dsdb._dsdb_dsa_recyclebin_enabled(self.samdb))
            self.assertEqual(self.enabled_features(self.partitions_dn()),
                             [feature])
            self.assertEqual(self.enabled_features(ntds_dn), [feature])

    def assert_dbcheck_clean(self):
        (result, out, err) = self.run_command(
            f"samba-tool dbcheck --cross-ncs -H {self.sam_path()}")
        self.assertEqual(result, 0, f"{out}\n{err}")
        self.assertIn("(0 errors)", out)
        self.assertNotIn("WARNING", out)


class RecycleBinFromReplicationTests(OptionalFeatureTestBase):
    """The Recycle Bin enabled by replication from a DC that has it
    enabled, before the change of CN=Partitions is replicated (MS-DRSR
    4.1.10.6.1)"""

    provision_args = "--function-level=2008_R2"

    def test_enable(self):
        samdb = self.samdb
        ntds_dn = samdb.get_dsServiceName()
        feature = self.feature_dn("Recycle Bin Feature").lower()
        self.assertEqual(self.enabled_features(self.partitions_dn()), [])
        self.assertEqual(self.enabled_features(ntds_dn), [])
        self.assertFalse(dsdb._dsdb_dsa_recyclebin_enabled(samdb))

        dsdb._dsdb_dsa_enable_recyclebin(samdb)

        self.assertTrue(dsdb._dsdb_dsa_recyclebin_enabled(samdb))
        self.assertEqual(self.enabled_features(self.partitions_dn()),
                         [feature])
        self.assertEqual(self.enabled_features(ntds_dn), [feature])

        # An object deleted now is a deleted-object, not recycled
        dn = f"CN=rbrepl,CN=Users,{samdb.domain_dn()}"
        samdb.add({"dn": dn,
                   "objectclass": "user",
                   "sAMAccountName": "rbrepl",
                   "description": "kept in the recycle bin"})
        res = samdb.search(base=dn, scope=ldb.SCOPE_BASE,
                           attrs=["objectGUID"])
        guid = str(ndr_unpack(misc.GUID, res[0]["objectGUID"][0]))
        samdb.delete(dn)
        res = samdb.search(base=f"<GUID={guid}>", scope=ldb.SCOPE_BASE,
                           attrs=["isRecycled", "description"],
                           controls=["show_deleted:1"])
        self.assertNotIn("isRecycled", res[0])
        self.assertEqual(str(res[0]["description"][0]),
                         "kept in the recycle bin")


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
        # The provision writes it, and so does the DC on startup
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

    def test_45_other_dc(self):
        """Another DC that does not advertise 32K pages, or that is the
        Domain Naming Master"""
        ntds = ldb.Dn(self.samdb, str(self.ntds_dn))
        servers_dn = ntds.parent().parent()
        dc2 = f"CN=OPTFEATDC2,{servers_dn}"
        dc2_ntds = f"CN=NTDS Settings,{dc2}"
        self.samdb.add({"dn": dc2, "objectClass": "server"})
        self.addCleanup(self.samdb.delete, dc2, ["tree_delete:1"])
        self.samdb.add({"dn": dc2_ntds,
                        "objectClass": "nTDSDSA",
                        "msDS-Behavior-Version": "10"},
                       ["relax:0"])

        self.assert_enable_fails(self.partitions_dn(),
                                 PAGES_32K_GUID,
                                 ldb.ERR_UNWILLING_TO_PERFORM,
                                 "OPTFEATDC2")
        self.assert_not_enabled()

        res = self.samdb.search(base=self.partitions_dn(),
                                scope=ldb.SCOPE_BASE,
                                attrs=["fSMORoleOwner"])
        owner = str(res[0]["fSMORoleOwner"][0])
        self.set_naming_master(dc2_ntds)
        self.addCleanup(self.set_naming_master, owner)

        self.assert_enable_fails(self.partitions_dn(),
                                 PAGES_32K_GUID,
                                 ldb.ERR_UNWILLING_TO_PERFORM,
                                 "not the Domain Naming Master")
        self.assert_not_enabled()

    def test_46_rodc_join_record(self):
        """The nTDSDSA object join.py adds for an RODC at level 2025, with
        msDS-JetDBPageSize, as Administrator with the rodc_join control"""
        ntds = ldb.Dn(self.samdb, str(self.ntds_dn))
        servers_dn = ntds.parent().parent()
        rodc = f"CN=OPTFEATRODC,{servers_dn}"
        rodc_ntds = f"CN=NTDS Settings,{rodc}"
        admindb = self.connect(self.admin_session())
        admindb.add({"dn": rodc, "objectClass": "server"})
        self.addCleanup(self.samdb.delete, rodc, ["tree_delete:1"])

        schema_dn = self.samdb.get_schema_basedn()
        admindb.add({"dn": rodc_ntds,
                     "objectClass": "nTDSDSA",
                     "objectCategory": f"CN=NTDS-DSA-RO,{schema_dn}",
                     "systemFlags":
                     str(dsdb.SYSTEM_FLAG_DISALLOW_MOVE_ON_DELETE),
                     "options": "37",
                     "msDS-Behavior-Version": "10",
                     "msDS-JetDBPageSize": "32768"},
                    ["rodc_join:1:1"])

        res = self.samdb.search(base=rodc_ntds,
                                scope=ldb.SCOPE_BASE,
                                attrs=["msDS-JetDBPageSize",
                                       "msDS-Behavior-Version"])
        self.assertEqual(int(res[0]["msDS-Behavior-Version"][0]), 10)
        self.assertEqual(int(res[0]["msDS-JetDBPageSize"][0]), 32768)

    def set_naming_master(self, ntds_dn):
        msg = ldb.Message()
        msg.dn = ldb.Dn(self.samdb, self.partitions_dn())
        msg["fSMORoleOwner"] = ldb.MessageElement(
            str(ntds_dn), ldb.FLAG_MOD_REPLACE, "fSMORoleOwner")
        self.samdb.modify(msg)

    def test_47_no_right(self):
        """A user without the Manage-Optional-Features right"""
        name = "optfeatuser"
        self.samdb.newuser(name, "1qaz@WSX3edc$RFV")
        user_dn = f"CN={name},CN=Users,{self.samdb.domain_dn()}"
        self.addCleanup(self.samdb.delete, user_dn)

        userdb = self.connect(self.user_session(user_dn))

        def enable(value):
            msg = ldb.Message()
            msg.dn = ldb.Dn(userdb, "")
            msg["enableOptionalFeature"] = ldb.MessageElement(
                value, ldb.FLAG_MOD_ADD, "enableOptionalFeature")
            with self.assertRaises(ldb.LdbError) as e:
                userdb.modify(msg)
            return e.exception.args

        num, estr = enable(f"{self.partitions_dn()}:{PAGES_32K_GUID}")
        self.assertEqual(num, ldb.ERR_INSUFFICIENT_ACCESS_RIGHTS, estr)

        # The user does not learn whether the scope exists
        num, estr = enable(f"CN=missing,{self.partitions_dn()}:"
                           f"{PAGES_32K_GUID}")
        self.assertEqual(num, ldb.ERR_INSUFFICIENT_ACCESS_RIGHTS, estr)

        # Malformed values
        for value, text in [
                (self.partitions_dn(), "unable to find GUID"),
                (f"{self.partitions_dn()}:not-a-guid", "bad GUID"),
                (f"=,=:{PAGES_32K_GUID}", "bad DN"),
                (f":{PAGES_32K_GUID}", "bad DN")]:
            num, estr = enable(value)
            self.assertEqual(num, ldb.ERR_UNWILLING_TO_PERFORM, estr)
            self.assertIn(text, estr)

        self.assert_not_enabled()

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

        self.assert_enable_fails(self.partitions_dn(),
                                 "00000000-1111-2222-3333-444444444444",
                                 ldb.ERR_OPERATIONS_ERROR,
                                 "unable to find optional feature")

        missing = f"CN=missing,{self.partitions_dn()}"
        self.assert_enable_fails(missing,
                                 PAGES_32K_GUID,
                                 ldb.ERR_OPERATIONS_ERROR,
                                 "does not exist")
        self.assert_not_enabled()

    def test_70_enable(self):
        """Enable it as Administrator, who has the
        Manage-Optional-Features right"""
        self.assertEqual(self.page_size(), 32768)
        self.samdb = self.connect(self.admin_session())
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

    def test_75_samba_tool_list(self):
        cmd = f"samba-tool forest optionalfeature list -H {self.sam_path()}"
        result, out, err = self.run_command(cmd)
        self.assertEqual(result, 0, err)
        self.assertIn("Database 32k Pages Feature\n"
                      f"    GUID: {PAGES_32K_GUID}\n"
                      "    Required forest functional level: 2025\n"
                      "    Enabled: yes\n", out)
        self.assertIn("Recycle Bin Feature\n"
                      f"    GUID: {RECYCLE_BIN_GUID}\n"
                      "    Required forest functional level: 2008 R2\n"
                      "    Enabled: no\n", out)

        cmd = ("samba-tool forest optionalfeature enable "
               f"-H {self.sam_path()} '{PAGES_32K_GUID}'")
        result, out, err = self.run_command(cmd)
        self.assertNotEqual(result, 0)
        self.assertIn("is already enabled", err)

        cmd = ("samba-tool forest optionalfeature enable "
               f"-H {self.sam_path()} 'No Such Feature'")
        result, out, err = self.run_command(cmd)
        self.assertNotEqual(result, 0)
        self.assertIn("Unknown optional feature", err)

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


class SambaToolEnable32kPagesTests(OptionalFeatureTestBase):
    """samba-tool forest optionalfeature enable, in a new 2025 forest"""

    provision_args = ("--base-schema=2025 "
                      "--function-level=2025 "
                      "--option='ad dc functional level = 2025'")

    def test_enable(self):
        cmd = ("samba-tool forest optionalfeature enable "
               f"-H {self.sam_path()} 'Database 32k Pages Feature'")
        result, out, err = self.run_command(cmd)
        self.assertEqual(result, 0, err)
        self.assertIn("Enabled Database 32k Pages Feature", out)

        feature = self.feature_dn("Database 32k Pages Feature").lower()
        self.assertIn(feature, self.enabled_features(self.partitions_dn()))


if __name__ == "__main__":
    import unittest
    unittest.main()

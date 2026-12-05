/* 
   ldb database library

   Copyright (C) Simo Sorce  2005
   Copyright (C) Stefan Metzmacher <metze@samba.org> 2007
   Copyright (C) Andrew Bartlett <abartlet@samba.org> 2009
   Copyright (C) Matthias Dieter Wallnöfer 2010

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.
   
   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.
   
   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

/*
 *  Name: ldb
 *
 *  Component: ldb deleted objects control module
 *
 *  Description: this module hides deleted and recylced objects, and returns
 *  them if the right control is there
 *
 *  Author: Stefan Metzmacher
 */

#include "includes.h"
#include <ldb_module.h>
#include "dsdb/samdb/samdb.h"
#include "dsdb/samdb/ldb_modules/util.h"

struct show_deleted_state {
	bool need_refresh;
	bool recycle_bin_enabled;
};

/*
 * With the Recycle Bin enabled, link values to and from deleted-objects
 * are kept, but they are only visible to a search with the
 * LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID control (MS-ADTS
 * 3.1.1.3.4.1.25). That applies to the returned attributes and to the
 * search filter.
 *
 * The backend evaluates the filter on the stored values, so the filter
 * is evaluated again here once the values are hidden. Hiding values
 * can only turn a comparison on a linked attribute from true to false,
 * so the backend is given a filter that matches at least the objects
 * the client should see: comparisons on linked attributes are kept
 * where a false result can only make the filter false, and are
 * replaced with a comparison that is always false elsewhere (below an
 * odd number of negations).
 */
struct show_deleted_links_context {
	struct ldb_module *module;
	struct ldb_request *req;
	const struct dsdb_schema *schema;

	/* The filter to evaluate again, or NULL */
	struct ldb_parse_tree *tree;

	/* Attributes requested only to evaluate the filter, or NULL */
	const char **added_attrs;
};

#define DELETE_MANGLED_PREFIX "\nDEL:"
#define DELETE_MANGLED_PREFIX_LEN 5
#define GUID_STRING_LEN 36

/*
 * Is this a delete-mangled RDN value (MS-ADTS 3.1.1.5.5): the name, a
 * newline, "DEL:" and the objectGUID as a string?
 */
static bool show_deleted_rdn_is_mangled(const struct ldb_val *rdn,
					struct GUID *guid)
{
	const size_t suffix_len = DELETE_MANGLED_PREFIX_LEN + GUID_STRING_LEN;
	const uint8_t *suffix = NULL;
	DATA_BLOB guid_blob = {};
	NTSTATUS status;
	int cmp;

	if (rdn == NULL || rdn->length <= suffix_len) {
		return false;
	}

	suffix = rdn->data + rdn->length - suffix_len;
	cmp = memcmp(suffix, DELETE_MANGLED_PREFIX, DELETE_MANGLED_PREFIX_LEN);
	if (cmp != 0) {
		return false;
	}

	guid_blob = data_blob_const(suffix + DELETE_MANGLED_PREFIX_LEN,
				    GUID_STRING_LEN);
	status = GUID_from_data_blob(&guid_blob, guid);
	if (!NT_STATUS_IS_OK(status)) {
		return false;
	}

	return true;
}

/*
 * Does this stored link value refer to a deleted-object? The stored DN
 * is updated when the target is renamed, so the target is deleted when
 * the RDN is delete-mangled with the GUID of the target (MS-ADTS
 * 3.1.1.5.2.4 uses the same test).
 */
static bool show_deleted_link_is_deactivated(
	struct show_deleted_links_context *ac,
	const struct dsdb_attribute *attr,
	const struct ldb_val *val)
{
	struct ldb_context *ldb = ldb_module_get_ctx(ac->module);
	/* A newline is stored as \0A in a DN */
	const char marker[] = "\\0ADEL:";
	TALLOC_CTX *frame = NULL;
	struct dsdb_dn *dsdb_dn = NULL;
	const struct ldb_val *rdn = NULL;
	struct GUID rdn_guid = {};
	struct GUID link_guid = {};
	const void *found = NULL;
	NTSTATUS status;
	bool mangled;
	bool deactivated = false;

	found = memmem(val->data, val->length, marker, sizeof(marker) - 1);
	if (found == NULL) {
		return false;
	}

	frame = talloc_stackframe();

	dsdb_dn = dsdb_dn_parse_trusted(frame,
					ldb,
					val,
					attr->syntax->ldap_oid);
	if (dsdb_dn == NULL) {
		goto done;
	}

	rdn = ldb_dn_get_rdn_val(dsdb_dn->dn);
	mangled = show_deleted_rdn_is_mangled(rdn, &rdn_guid);
	if (!mangled) {
		goto done;
	}

	status = dsdb_get_extended_dn_guid(dsdb_dn->dn, &link_guid, "GUID");
	if (!NT_STATUS_IS_OK(status)) {
		goto done;
	}

	deactivated = GUID_equal(&rdn_guid, &link_guid);
done:
	TALLOC_FREE(frame);
	return deactivated;
}

/*
 * Remove the link values a search without the control must not see.
 */
static void show_deleted_hide_links(struct show_deleted_links_context *ac,
				    struct ldb_message *msg)
{
	const struct ldb_val *rdn = ldb_dn_get_rdn_val(msg->dn);
	struct GUID guid = {};
	bool deleted_object;
	unsigned int i = 0;

	/* Nothing stored on a deleted-object is visible */
	deleted_object = show_deleted_rdn_is_mangled(rdn, &guid);

	while (i < msg->num_elements) {
		struct ldb_message_element *el = &msg->elements[i];
		const struct dsdb_attribute *attr = NULL;
		unsigned int j;
		unsigned int k = 0;

		attr = dsdb_attribute_by_lDAPDisplayName(ac->schema, el->name);
		if (attr == NULL || attr->linkID == 0) {
			i++;
			continue;
		}

		if (deleted_object) {
			ldb_msg_remove_element(msg, el);
			continue;
		}

		for (j = 0; j < el->num_values; j++) {
			bool deactivated;

			deactivated = show_deleted_link_is_deactivated(
				ac, attr, &el->values[j]);
			if (deactivated) {
				continue;
			}
			el->values[k] = el->values[j];
			k++;
		}

		if (k == 0) {
			ldb_msg_remove_element(msg, el);
			continue;
		}
		el->num_values = k;
		i++;
	}
}

static int show_deleted_links_callback(struct ldb_request *req,
				       struct ldb_reply *ares)
{
	struct show_deleted_links_context *ac = NULL;
	struct ldb_context *ldb = NULL;
	struct ldb_message *msg = NULL;
	unsigned int i;
	int ret;

	ac = talloc_get_type_abort(req->context,
				   struct show_deleted_links_context);
	ldb = ldb_module_get_ctx(ac->module);

	if (ares == NULL) {
		return ldb_module_done(ac->req,
				       NULL,
				       NULL,
				       LDB_ERR_OPERATIONS_ERROR);
	}
	if (ares->error != LDB_SUCCESS) {
		return ldb_module_done(ac->req,
				       ares->controls,
				       ares->response,
				       ares->error);
	}

	switch (ares->type) {
	case LDB_REPLY_REFERRAL:
		return ldb_module_send_referral(ac->req, ares->referral);

	case LDB_REPLY_DONE:
		return ldb_module_done(ac->req,
				       ares->controls,
				       ares->response,
				       LDB_SUCCESS);

	case LDB_REPLY_ENTRY:
		break;
	}

	msg = ares->message;

	show_deleted_hide_links(ac, msg);

	if (ac->tree != NULL) {
		bool matched = false;

		ret = ldb_match_msg_error(
			ldb, msg, ac->tree, NULL, LDB_SCOPE_SUBTREE, &matched);
		if (ret != LDB_SUCCESS) {
			return ldb_module_done(ac->req, NULL, NULL, ret);
		}
		if (!matched) {
			TALLOC_FREE(ares);
			return LDB_SUCCESS;
		}
	}

	for (i = 0; ac->added_attrs != NULL && ac->added_attrs[i] != NULL; i++)
	{
		ldb_msg_remove_attr(msg, ac->added_attrs[i]);
	}

	return ldb_module_send_entry(ac->req, msg, ares->controls);
}

static bool show_deleted_attr_is_link(const struct dsdb_schema *schema,
				      const char *name)
{
	const struct dsdb_attribute *attr = NULL;

	if (name == NULL) {
		return false;
	}

	attr = dsdb_attribute_by_lDAPDisplayName(schema, name);
	if (attr == NULL) {
		return false;
	}

	return attr->linkID != 0;
}

struct show_deleted_tree_state {
	const struct dsdb_schema *schema;
	const char **attrs;
	bool has_link;
	bool failed;
};

/*
 * Note the attributes a filter uses, and if any of them is a linked
 * attribute.
 */
static int show_deleted_tree_attrs(struct ldb_parse_tree *tree,
				   void *private_data)
{
	struct show_deleted_tree_state *state = private_data;
	const char *name = ldb_parse_tree_get_attr(tree);
	bool is_link;
	bool ok;

	if (name == NULL) {
		return LDB_SUCCESS;
	}

	is_link = show_deleted_attr_is_link(state->schema, name);
	if (is_link) {
		state->has_link = true;
	}

	ok = ldb_attr_in_list(state->attrs, name);
	if (ok) {
		return LDB_SUCCESS;
	}

	state->attrs = str_list_add_const(state->attrs, name);
	if (state->attrs == NULL) {
		state->failed = true;
		return LDB_ERR_OPERATIONS_ERROR;
	}

	return LDB_SUCCESS;
}

/*
 * Build the filter for the backend: a comparison on a linked attribute
 * below an odd number of negations is replaced with (!(objectClass=*)),
 * which never matches.
 */
static struct ldb_parse_tree *show_deleted_links_tree(
	TALLOC_CTX *mem_ctx,
	const struct dsdb_schema *schema,
	struct ldb_parse_tree *tree,
	bool negated)
{
	struct ldb_parse_tree *new_tree = NULL;
	struct ldb_parse_tree *child = NULL;
	const char *name = NULL;
	bool is_link;
	unsigned int i;

	new_tree = talloc(mem_ctx, struct ldb_parse_tree);
	if (new_tree == NULL) {
		return NULL;
	}
	*new_tree = *tree;

	switch (tree->operation) {
	case LDB_OP_AND:
	case LDB_OP_OR:
		new_tree->u.list.elements = talloc_array(
			new_tree,
			struct ldb_parse_tree *,
			tree->u.list.num_elements);
		if (new_tree->u.list.elements == NULL) {
			goto fail;
		}
		for (i = 0; i < tree->u.list.num_elements; i++) {
			child = show_deleted_links_tree(
				new_tree,
				schema,
				tree->u.list.elements[i],
				negated);
			if (child == NULL) {
				goto fail;
			}
			new_tree->u.list.elements[i] = child;
		}
		return new_tree;

	case LDB_OP_NOT:
		child = show_deleted_links_tree(new_tree,
						schema,
						tree->u.isnot.child,
						!negated);
		if (child == NULL) {
			goto fail;
		}
		new_tree->u.isnot.child = child;
		return new_tree;

	default:
		break;
	}

	if (!negated) {
		return new_tree;
	}

	name = ldb_parse_tree_get_attr(tree);
	is_link = show_deleted_attr_is_link(schema, name);
	if (!is_link) {
		return new_tree;
	}

	child = talloc_zero(new_tree, struct ldb_parse_tree);
	if (child == NULL) {
		goto fail;
	}
	child->operation = LDB_OP_PRESENT;
	child->u.present.attr = "objectClass";

	new_tree->operation = LDB_OP_NOT;
	new_tree->u.isnot.child = child;

	return new_tree;
fail:
	TALLOC_FREE(new_tree);
	return NULL;
}

/*
 * Prepare to hide the deactivated links from the search results and
 * from the filter.
 */
static int show_deleted_links_prepare(struct ldb_module *module,
				      struct ldb_request *req,
				      const struct dsdb_schema *schema,
				      struct ldb_parse_tree **_tree,
				      const char *const **_attrs,
				      struct show_deleted_links_context **_ac)
{
	struct ldb_context *ldb = ldb_module_get_ctx(module);
	struct show_deleted_links_context *ac = NULL;
	struct show_deleted_tree_state state = {
		.schema = schema,
	};
	const char *const *req_attrs = req->op.search.attrs;
	struct ldb_parse_tree *down_tree = NULL;
	bool all_attrs;
	unsigned int i;

	ac = talloc_zero(req, struct show_deleted_links_context);
	if (ac == NULL) {
		return ldb_oom(ldb);
	}
	ac->module = module;
	ac->req = req;
	ac->schema = schema;

	*_ac = ac;

	state.attrs = talloc_zero_array(ac, const char *, 1);
	if (state.attrs == NULL) {
		return ldb_oom(ldb);
	}

	ldb_parse_tree_walk(req->op.search.tree,
			    show_deleted_tree_attrs,
			    &state);
	if (state.failed) {
		return ldb_oom(ldb);
	}
	if (!state.has_link) {
		/* The filter can't see any links */
		return LDB_SUCCESS;
	}

	down_tree = show_deleted_links_tree(ac,
					    schema,
					    req->op.search.tree,
					    false);
	if (down_tree == NULL) {
		return ldb_oom(ldb);
	}

	ac->tree = req->op.search.tree;
	*_tree = down_tree;

	all_attrs = (req_attrs == NULL) || ldb_attr_in_list(req_attrs, "*");
	if (all_attrs) {
		/* The filter attributes are returned already */
		return LDB_SUCCESS;
	}

	/* Ask for the attributes of the filter too, and remove them again */
	ac->added_attrs = talloc_zero_array(ac, const char *, 1);
	if (ac->added_attrs == NULL) {
		return ldb_oom(ldb);
	}
	for (i = 0; state.attrs[i] != NULL; i++) {
		bool requested = ldb_attr_in_list(req_attrs, state.attrs[i]);

		if (requested) {
			continue;
		}
		ac->added_attrs = str_list_add_const(ac->added_attrs,
						     state.attrs[i]);
		if (ac->added_attrs == NULL) {
			return ldb_oom(ldb);
		}
	}
	for (i = 0; req_attrs[i] != NULL; i++) {
		state.attrs = str_list_add_const(state.attrs, req_attrs[i]);
		if (state.attrs == NULL) {
			return ldb_oom(ldb);
		}
	}

	*_attrs = state.attrs;

	return LDB_SUCCESS;
}

static int show_deleted_search(struct ldb_module *module, struct ldb_request *req)
{
	struct ldb_context *ldb;
	struct ldb_control *show_del, *show_rec;
	struct ldb_control *show_links = NULL;
	struct ldb_control *hide_links = NULL;
	struct ldb_request *down_req;
	struct ldb_parse_tree *new_tree = req->op.search.tree;
	struct ldb_parse_tree *search_tree = req->op.search.tree;
	const char *const *search_attrs = req->op.search.attrs;
	struct show_deleted_links_context *links_ac = NULL;
	const struct dsdb_schema *schema = NULL;
	struct show_deleted_state *state;
	int ret;
	const char *exclude_filter = NULL;

	/* do not manipulate our control entries */
	if (ldb_dn_is_special(req->op.search.base)) {
		return ldb_next_request(module, req);
	}

	ldb = ldb_module_get_ctx(module);

	/* This is the logic from MS-ADTS 3.1.1.3.4.1.14 that
	   determines if objects are visible

	   Extended control name                     Deleted-objects      Tombstones        Recycled-objects
	   LDAP_SERVER_SHOW_DELETED_OID              Visible              Visible           Not Visible
	   LDAP_SERVER_SHOW_RECYCLED_OID             Visible              Visible           Visible

	   Note that if the recycle bin is disabled, then the
	   isRecycled attribute is ignored, and objects are either
	   "normal" or "tombstone".

	   When the recycle bin is enabled, then objects are in one of
	   3 states, "normal", "deleted" or "recycled"
	*/

	/* check if there's a show deleted control */
	show_del = ldb_request_get_control(req, LDB_CONTROL_SHOW_DELETED_OID);
	/* check if there's a show recycled control */
	show_rec = ldb_request_get_control(req, LDB_CONTROL_SHOW_RECYCLED_OID);

	state = talloc_get_type(ldb_module_get_private(module),
				struct show_deleted_state);

	/* Note that state may be NULL during initialisation */
	if (state != NULL && state->need_refresh) {
		/*
		 * Do not move this assignment, it can cause recursion
		 * loops!
		 */
		state->need_refresh = false;
		ret = dsdb_recyclebin_enabled(module,
					      &state->recycle_bin_enabled);
		if (ret != LDB_SUCCESS) {
			state->recycle_bin_enabled = false;
			/*
			 * We can fail to find the feature object
			 * during provision. Ignore any such error and
			 * assume the recycle bin cannot be enabled at
			 * this point in time.
			 */
			if (ret != LDB_ERR_NO_SUCH_OBJECT) {
				state->need_refresh = true;
				if (show_rec != NULL || show_del != NULL) {
					return LDB_ERR_UNWILLING_TO_PERFORM;
				}
			}
		}
	}

	/*
	 * When recycle bin is not enabled, then all we look
	 * at is the isDeleted attribute. We hide objects with this
	 * attribute set to TRUE when the client has not specified either
	 * SHOW_DELETED or SHOW_RECYCLED
	 */
	if (show_rec == NULL && show_del == NULL) {
		/* We don't want deleted or recycled objects,
		 * which we get by filtering on isDeleted */
		exclude_filter = "isDeleted";
	} else {
		if (state != NULL && state->recycle_bin_enabled) {
			/*
			 * The recycle bin is enabled, so we want deleted not
			 * recycled.
			 */
			if (show_rec == NULL) {
				exclude_filter = "isRecycled";
			}
		}
	}

	/*
	 * Link values to and from deleted-objects only exist with the
	 * Recycle Bin enabled. The extended_dn_in module marks the
	 * searches that must not see them, which leaves out the
	 * searches of the modules between it and us.
	 */
	show_links = ldb_request_get_control(
		req, LDB_CONTROL_SHOW_DEACTIVATED_LINK_OID);
	hide_links = ldb_request_get_control(
		req, DSDB_CONTROL_HIDE_DEACTIVATED_LINKS_OID);
	if (state != NULL && state->recycle_bin_enabled && hide_links != NULL)
	{
		schema = dsdb_get_schema(ldb, req);
	}
	if (schema != NULL) {
		ret = show_deleted_links_prepare(module,
						 req,
						 schema,
						 &search_tree,
						 &search_attrs,
						 &links_ac);
		if (ret != LDB_SUCCESS) {
			return ret;
		}
		new_tree = search_tree;
	}

	if (exclude_filter != NULL) {
		new_tree = talloc(req, struct ldb_parse_tree);
		if (!new_tree) {
			return ldb_oom(ldb);
		}
		new_tree->operation = LDB_OP_AND;
		new_tree->u.list.num_elements = 2;
		new_tree->u.list.elements = talloc_array(new_tree, struct ldb_parse_tree *, 2);
		if (!new_tree->u.list.elements) {
			return ldb_oom(ldb);
		}

		new_tree->u.list.elements[0] = talloc(new_tree->u.list.elements, struct ldb_parse_tree);
		new_tree->u.list.elements[0]->operation = LDB_OP_NOT;
		new_tree->u.list.elements[0]->u.isnot.child =
			talloc(new_tree->u.list.elements, struct ldb_parse_tree);
		if (!new_tree->u.list.elements[0]->u.isnot.child) {
			return ldb_oom(ldb);
		}
		new_tree->u.list.elements[0]->u.isnot.child->operation = LDB_OP_EQUALITY;
		new_tree->u.list.elements[0]->u.isnot.child->u.equality.attr = exclude_filter;
		new_tree->u.list.elements[0]->u.isnot.child->u.equality.value = data_blob_string_const("TRUE");
		new_tree->u.list.elements[1] = search_tree;
	}

	if (links_ac != NULL) {
		ret = ldb_build_search_req_ex(&down_req,
					      ldb,
					      req,
					      req->op.search.base,
					      req->op.search.scope,
					      new_tree,
					      search_attrs,
					      req->controls,
					      links_ac,
					      show_deleted_links_callback,
					      req);
	} else {
		ret = ldb_build_search_req_ex(&down_req,
					      ldb,
					      req,
					      req->op.search.base,
					      req->op.search.scope,
					      new_tree,
					      req->op.search.attrs,
					      req->controls,
					      req,
					      dsdb_next_callback,
					      req);
	}
	LDB_REQ_SET_LOCATION(down_req);
	if (ret != LDB_SUCCESS) {
		return ret;
	}

	if (show_links != NULL) {
		show_links->critical = 0;
	}

	/* mark the controls as done */
	if (show_del != NULL) {
		show_del->critical = 0;
	}
	if (show_rec != NULL) {
		show_rec->critical = 0;
	}

	/* perform the search */
	return ldb_next_request(module, down_req);
}

static int show_deleted_init(struct ldb_module *module)
{
	struct ldb_context *ldb;
	int ret;
	struct show_deleted_state *state;

	state = talloc_zero(module, struct show_deleted_state);
	if (state == NULL) {
		return ldb_module_oom(module);
	}
	state->need_refresh = true;

	ldb = ldb_module_get_ctx(module);

	ret = ldb_mod_register_control(module, LDB_CONTROL_SHOW_DELETED_OID);
	if (ret != LDB_SUCCESS) {
		ldb_debug(ldb, LDB_DEBUG_ERROR,
			"show_deleted: Unable to register control with rootdse!\n");
		return ldb_operr(ldb);
	}

	ret = ldb_mod_register_control(module, LDB_CONTROL_SHOW_RECYCLED_OID);
	if (ret != LDB_SUCCESS) {
		ldb_debug(ldb, LDB_DEBUG_ERROR,
			"show_deleted: Unable to register control with rootdse!\n");
		return ldb_operr(ldb);
	}

	ret = ldb_mod_register_control(module,
				       LDB_CONTROL_SHOW_DEACTIVATED_LINK_OID);
	if (ret != LDB_SUCCESS) {
		ldb_debug(ldb,
			  LDB_DEBUG_ERROR,
			  "show_deleted: Unable to register control with "
			  "rootdse!\n");
		return ldb_operr(ldb);
	}

	ret = ldb_next_init(module);

	ldb_module_set_private(module, state);

	return ret;
}

/*
 * The recycle bin can be enabled by replication or by another process,
 * and it can't be disabled again. Check again in each transaction until
 * we see it enabled.
 */
static int show_deleted_start_transaction(struct ldb_module *module)
{
	void *private_data = ldb_module_get_private(module);
	struct show_deleted_state *state = NULL;

	state = talloc_get_type(private_data, struct show_deleted_state);
	if (state != NULL && !state->recycle_bin_enabled) {
		state->need_refresh = true;
	}

	return ldb_next_start_trans(module);
}

static const struct ldb_module_ops ldb_show_deleted_module_ops = {
	.name		   = "show_deleted",
	.search            = show_deleted_search,
	.start_transaction = show_deleted_start_transaction,
	.init_context	   = show_deleted_init
};

int ldb_show_deleted_module_init(const char *version)
{
	LDB_MODULE_CHECK_VERSION(version);
	return ldb_register_module(&ldb_show_deleted_module_ops);
}

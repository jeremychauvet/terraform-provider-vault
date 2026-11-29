// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-provider-vault/internal/identity/entity"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/testutil"
)

func TestDataSourceIdentityEntityName(t *testing.T) {
	t.Parallel()
	entity := acctest.RandomWithPrefix("test-entity")

	resourceName := "data.vault_identity_entity.entity"
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck:                 func() { testutil.TestAccPreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testDataSourceIdentityEntity_configName(entity),
				Check: resource.ComposeTestCheckFunc(
					testDataSourceIdentityEntity_check(resourceName),
					resource.TestCheckResourceAttr(resourceName, "entity_name", entity),
					resource.TestCheckResourceAttr(resourceName, "policies.#", "1"),
					resource.TestCheckResourceAttr(resourceName, "metadata.version", "1"),
				),
			},
		},
	})
}

func TestDataSourceIdentityEntityAlias(t *testing.T) {
	t.Parallel()
	entity := acctest.RandomWithPrefix("test-entity")

	resourceName := "data.vault_identity_entity.entity"
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck:                 func() { testutil.TestAccPreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testDataSourceIdentityEntity_configAlias(entity),
				Check: resource.ComposeTestCheckFunc(
					testDataSourceIdentityEntity_check(resourceName),
					resource.TestCheckResourceAttr(resourceName, "entity_name", entity),
					resource.TestCheckResourceAttr(resourceName, "policies.#", "1"),
					resource.TestCheckResourceAttr(resourceName, "metadata.version", "1"),
					resource.TestCheckResourceAttr(resourceName, "aliases.#", "1"),
				),
			},
		},
	})
}

func testDataSourceIdentityEntity_check(resourceName string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, err := testutil.GetResourceFromRootModule(s, resourceName)
		if err != nil {
			return err
		}

		client, err := provider.GetClient(rs.Primary, testProvider.Meta())
		if err != nil {
			return err
		}

		resp, err := identityEntityLookup(client, map[string]interface{}{"id": rs.Primary.ID})
		if err != nil {
			return err
		}

		tAttrs := []*testutil.VaultStateTest{
			{
				ResourceName: resourceName,
				StateAttr:    "id",
				VaultAttr:    "id",
			},
			{
				ResourceName: resourceName,
				StateAttr:    "entity_id",
				VaultAttr:    "id",
			},
			{
				ResourceName: resourceName,
				StateAttr:    "entity_name",
				VaultAttr:    "name",
			},
		}

		return testutil.AssertVaultStateFromResp(resp, s, entity.LookupPath, tAttrs...)
	}
}

func testDataSourceIdentityEntity_configName(entityName string) string {
	return fmt.Sprintf(`
resource "vault_identity_entity" "entity" {
  name = "%s"
  policies = ["test"]
  metadata = {
    version = "1"
  }
}

data "vault_identity_entity" "entity" {
  entity_name = vault_identity_entity.entity.name
}
`, entityName)
}

func testDataSourceIdentityEntity_configAlias(entityName string) string {
	return fmt.Sprintf(`
resource "vault_identity_entity" "entity" {
  name = "%s"
  policies = ["test"]
  metadata = {
    version = "1"
  }
}

resource "vault_auth_backend" "github" {
  type = "github"
  path = "github-%s"
}

resource "vault_identity_entity_alias" "entity_alias" {
  name = "%s"
  mount_accessor = vault_auth_backend.github.accessor
  canonical_id = vault_identity_entity.entity.id
}

data "vault_identity_entity" "entity" {
  alias_name = vault_identity_entity_alias.entity_alias.name
  alias_mount_accessor = vault_identity_entity_alias.entity_alias.mount_accessor
}
`, entityName, entityName, entityName)
}

// Reading an entity that has an alias merged from another entity used to
// panic, because the alias merged_from_canonical_ids was not converted to a
// set before hashing. See
// https://github.com/hashicorp/terraform-provider-vault/issues/2463
func TestDataSourceIdentityEntityMergedAlias(t *testing.T) {
	t.Parallel()
	toEntity := acctest.RandomWithPrefix("test-entity-to")
	fromEntity := acctest.RandomWithPrefix("test-entity-from")
	toMount := acctest.RandomWithPrefix("userpass-to")
	fromMount := acctest.RandomWithPrefix("userpass-from")

	var fromEntityID string
	resourceName := "data.vault_identity_entity.entity"
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck:                 func() { testutil.TestAccPreCheck(t) },
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					client := testProvider.Meta().(*provider.ProviderMeta).MustGetClient()
					fromEntityID = testDataSourceIdentityEntity_mergeEntities(t, client, toEntity, fromEntity, toMount, fromMount)
				},
				Config: fmt.Sprintf(`
data "vault_identity_entity" "entity" {
  entity_name = "%s"
}
`, toEntity),
				Check: resource.ComposeTestCheckFunc(
					testDataSourceIdentityEntity_check(resourceName),
					resource.TestCheckResourceAttr(resourceName, "entity_name", toEntity),
					resource.TestCheckResourceAttr(resourceName, "aliases.#", "2"),
					func(s *terraform.State) error {
						return resource.TestCheckTypeSetElemNestedAttrs(resourceName, "aliases.*", map[string]string{
							"mount_path":                  "auth/" + fromMount + "/",
							"merged_from_canonical_ids.#": "1",
							"merged_from_canonical_ids.0": fromEntityID,
						})(s)
					},
				),
			},
		},
	})
}

// testDataSourceIdentityEntity_mergeEntities creates two entities, each with an
// alias on its own userpass mount, then merges the second one into the first.
// It returns the ID of the merged (deleted) entity.
func testDataSourceIdentityEntity_mergeEntities(t *testing.T, client *api.Client, toEntity, fromEntity, toMount, fromMount string) string {
	t.Helper()

	createEntityWithAlias := func(entityName, mount string) string {
		if err := client.Sys().EnableAuthWithOptions(mount, &api.EnableAuthOptions{Type: "userpass"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := client.Sys().DisableAuth(mount); err != nil {
				t.Logf("failed to disable auth mount %q: %s", mount, err)
			}
		})

		authMount, err := client.Sys().GetAuthWithContext(context.Background(), mount)
		if err != nil {
			t.Fatal(err)
		}

		resp, err := client.Logical().Write("identity/entity", map[string]interface{}{"name": entityName})
		if err != nil {
			t.Fatal(err)
		}
		entityID := resp.Data["id"].(string)

		if _, err := client.Logical().Write("identity/entity-alias", map[string]interface{}{
			"name":           entityName,
			"canonical_id":   entityID,
			"mount_accessor": authMount.Accessor,
		}); err != nil {
			t.Fatal(err)
		}
		return entityID
	}

	toEntityID := createEntityWithAlias(toEntity, toMount)
	t.Cleanup(func() {
		if _, err := client.Logical().Delete("identity/entity/id/" + toEntityID); err != nil {
			t.Logf("failed to delete entity %q: %s", toEntityID, err)
		}
	})
	fromEntityID := createEntityWithAlias(fromEntity, fromMount)

	if _, err := client.Logical().Write("identity/entity/merge", map[string]interface{}{
		"to_entity_id":    toEntityID,
		"from_entity_ids": []string{fromEntityID},
	}); err != nil {
		t.Fatal(err)
	}

	return fromEntityID
}

# Throwaway lab: one Windows Server 2022 domain controller, no public IP, no inbound rules.
# Managed only through Azure Run Command. Create, use, then `terraform destroy`.
terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "azurerm" {
  features {
    resource_group { prevent_deletion_if_contains_resources = false }
  }
}

variable "location" {
  type    = string
  default = "northcentralus"
}

resource "random_string" "suffix" {
  length  = 5
  upper   = false
  special = false
}

# Local admin password for the VM: generated, kept only in local state, never output.
resource "random_password" "admin" {
  length           = 28
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
  override_special = "!#%*-_+="
}

locals {
  name = "aarlab-${random_string.suffix.result}"
  tags = { project = "ad-access-review", lifetime = "throwaway" }
}

resource "azurerm_resource_group" "lab" {
  name     = "rg-${local.name}"
  location = var.location
  tags     = local.tags
}

resource "azurerm_virtual_network" "lab" {
  name                = "vnet-${local.name}"
  address_space       = ["10.40.0.0/16"]
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags
}

resource "azurerm_subnet" "dc" {
  name                 = "snet-dc"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = ["10.40.1.0/24"]
  # Outbound only, so the DC can download PowerShell 7; nothing can reach it from outside.
  default_outbound_access_enabled = true
}

# No inbound allow rules: Azure's default rules deny all inbound traffic from the internet.
resource "azurerm_network_security_group" "dc" {
  name                = "nsg-${local.name}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags
}

resource "azurerm_subnet_network_security_group_association" "dc" {
  subnet_id                 = azurerm_subnet.dc.id
  network_security_group_id = azurerm_network_security_group.dc.id
}

resource "azurerm_network_interface" "dc" {
  name                = "nic-${local.name}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags
  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.dc.id
    private_ip_address_allocation = "Static"
    private_ip_address            = "10.40.1.4"
  }
}

resource "azurerm_windows_virtual_machine" "dc" {
  name                  = "dc01"
  computer_name         = "DC01"
  resource_group_name   = azurerm_resource_group.lab.name
  location              = azurerm_resource_group.lab.location
  size                  = "Standard_B2as_v2"
  admin_username        = "labadmin"
  admin_password        = random_password.admin.result
  network_interface_ids = [azurerm_network_interface.dc.id]
  tags                  = local.tags

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }
  source_image_reference {
    publisher = "MicrosoftWindowsServer"
    offer     = "WindowsServer"
    sku       = "2022-datacenter-azure-edition-smalldisk"
    version   = "latest"
  }
}

output "resource_group" { value = azurerm_resource_group.lab.name }
output "vm_name" { value = azurerm_windows_virtual_machine.dc.name }

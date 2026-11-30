module "db" {
  source = "./modules/db"
}

# MODULE_OUTPUT_UNMARKED: the inner output is sensitive, this one drops the marker.
output "db_password" {
  value = module.db.password
}

output "db_endpoint" {
  value = module.db.endpoint
}

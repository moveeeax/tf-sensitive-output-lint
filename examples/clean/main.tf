variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_db_instance" "main" {
  identifier = "app"
  username   = "app"
  password   = var.db_password
}

resource "random_password" "api" {
  length = 32
}

# Marked sensitive, so Terraform redacts it in plan and apply output.
output "db_password" {
  value       = aws_db_instance.main.password
  sensitive   = true
  description = "Master password, stored in the state file only."
}

output "api_token" {
  value     = random_password.api.result
  sensitive = true
}

# Not a secret, so no marker needed.
output "db_endpoint" {
  value       = aws_db_instance.main.endpoint
  description = "Host:port the application connects to."
}

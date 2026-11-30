variable "db_password" {
  type      = string
  sensitive = true
}

variable "region" {
  type    = string
  default = "eu-central-1"
}

resource "aws_db_instance" "main" {
  identifier = "app"
  username   = "app"
  password   = var.db_password
}

resource "aws_iam_access_key" "ci" {
  user = "ci"
}

resource "tls_private_key" "ca" {
  algorithm = "RSA"
}

locals {
  creds = {
    user = aws_db_instance.main.username
    pw   = aws_db_instance.main.password
  }
}

# SENSITIVE_VAR_LEAK: the variable is sensitive, the output is not.
output "password_in" {
  value = var.db_password
}

# SECRET_ATTRIBUTE_LEAK: no variable involved, Terraform says nothing.
output "db_password" {
  value = aws_db_instance.main.password
}

# WHOLE_RESOURCE_EXPORT: the object carries .secret.
output "ci_key" {
  value = aws_iam_access_key.ci
}

# SECRET_ATTRIBUTE_LEAK reached through a local, and a multi-line expression.
output "connection" {
  value = {
    host = aws_db_instance.main.endpoint
    auth = local.creds
  }
}

# SECRET_ATTRIBUTE_LEAK on a provider that is not AWS.
output "ca_key" {
  value = tls_private_key.ca.private_key_pem
}

# SENSITIVE_IN_DESCRIPTION: the literal is the secret.
output "bootstrap_hint" {
  value       = var.region
  description = "Temporary bootstrap credential: password=S3cr3tBootstrapValue99"
}

# SUSPICIOUS_OUTPUT_NAME: nothing resolvable, but the name says enough.
output "service_token" {
  value = jsondecode(file("${path.module}/token.json")).value
}

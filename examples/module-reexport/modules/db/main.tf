resource "aws_db_instance" "this" {
  identifier = "app"
  username   = "app"
  password   = "replaced-by-secrets-manager"
}

output "password" {
  value     = aws_db_instance.this.password
  sensitive = true
}

output "endpoint" {
  value = aws_db_instance.this.endpoint
}

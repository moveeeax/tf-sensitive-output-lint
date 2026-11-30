# tf-sensitive-output-lint
Lints Terraform output blocks that leak secrets - a sensitive variable, a known-secret resource attribute or a whole resource object exported without sensitive = true. Pure HCL text parsing, no terraform init.

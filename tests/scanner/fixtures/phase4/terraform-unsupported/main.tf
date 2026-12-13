module "remote_network" {
  source = "https://example.invalid/modules/network"
}

resource "aws_security_group" "generated_rules" {
  name = "generated-rules"

  dynamic "ingress" {
    for_each = var.ingress_rules
    content {
      protocol    = ingress.value.protocol
      from_port   = ingress.value.from_port
      to_port     = ingress.value.to_port
      cidr_blocks = ingress.value.cidr_blocks
    }
  }
}

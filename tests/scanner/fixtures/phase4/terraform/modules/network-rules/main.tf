variable "ssh_ranges" {
  type    = list(string)
  default = []
}

resource "aws_security_group" "module_rules" {
  name = "module-rules"

  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = var.ssh_ranges
  }
}

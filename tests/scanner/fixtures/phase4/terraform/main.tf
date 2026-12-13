variable "volume_encrypted" {
  type    = bool
  default = true
}

resource "aws_s3_bucket" "logs" {
  bucket = "logs-example"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = "logs-example"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_blocks       = ["0.0.0.0/0", "::/0"]
  security_group_id = "sg-example"
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = var.volume_encrypted
}

resource "aws_db_instance" "database" {
  identifier          = "example-db"
  publicly_accessible = false
  storage_encrypted   = true
  deletion_protection = true
}

resource "aws_cloudtrail" "audit" {
  name                          = "audit-trail"
  enable_log_file_validation    = true
}

resource "aws_kms_key" "audit" {
  enable_key_rotation = true
}

resource "aws_ecr_repository" "application" {
  name = "application"
  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_iam_policy" "wildcard" {
  name = "wildcard-example"
  policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["*"]
        Resource = "*"
      }
    ]
  }
}

resource "aws_iam_policy" "deny_heredoc" {
  name   = "deny-heredoc-example"
  policy = <<-JSON
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Deny",
        "Action": "*",
        "Resource": "*"
      }]
    }
  JSON
}

resource "aws_lb" "web" {
  name     = "web-example"
  internal = false
  scheme   = "internet-facing"
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.web.arn
  protocol          = "HTTP"
  port              = 80
  default_action {
    type             = "forward"
    target_group_arn = "arn:example:target-group"
  }
}

module "network_rules" {
  source     = "./modules/network-rules"
  ssh_ranges = ["10.20.0.0/16"]
}

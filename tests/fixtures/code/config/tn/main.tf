resource "aws_lb_listener" "https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}

resource "aws_lb_listener" "http" {
  port     = 80
  protocol = "HTTP"
}

resource "aws_lb_listener" "from_var" {
  protocol   = "HTTPS"
  ssl_policy = var.ssl_policy
}

resource "aws_api_gateway_domain_name" "pq" {
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_1_2_PQ_2025_09"
}

resource "tls_private_key" "modern" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

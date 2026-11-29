# Excerpt from the private MailSentinel repository, shown for evaluation only.
# Not a standalone Terraform root. All rights reserved.
#
# Highlights:
# 1. Hardened Fargate task definition (UID 65532:65532, read-only rootfs, drop ALL,
#    initProcessEnabled, ECS Exec disabled, aligned scan/ALB/stop timeout chain).
# 2. ALB TLS 1.3 listener (ELBSecurityPolicy-TLS13-1-2-2021-06) + XFF append mode.
# 3. Live AWS bug fix: conditional dynamic "load_balancer" and
#    health_check_grace_period_seconds gated on var.acm_certificate_arn != "".

resource "aws_ecs_task_definition" "api" {
  family                   = "${var.name_prefix}-api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.task_cpu
  memory                   = var.task_memory
  execution_role_arn       = var.execution_role_arn
  task_role_arn            = var.task_role_arn

  container_definitions = jsonencode([
    {
      name                   = "api"
      image                  = var.container_image
      essential              = true
      user                   = "65532:65532"
      readonlyRootFilesystem = true
      stopTimeout            = local.container_stop_timeout_secs
      linuxParameters = {
        initProcessEnabled = true
        capabilities = {
          drop = ["ALL"]
        }
      }
      portMappings = [
        {
          containerPort = var.container_port
          protocol      = "tcp"
        }
      ]
      environment = [
        { name = "AWS_REGION", value = var.region },
        { name = "APP_ENV", value = "production" },
        { name = "MAILSENTINEL_REPOSITORY", value = "dynamodb" },
        { name = "MAILSENTINEL_TABLE_NAME", value = var.dynamodb_table_name },
        { name = "MAILSENTINEL_COGNITO_ISSUER", value = var.cognito_issuer_url },
        { name = "MAILSENTINEL_COGNITO_CLIENT_ID", value = var.cognito_client_id },
        { name = "MAILSENTINEL_CORS_ORIGINS", value = join(",", var.cors_origins) },
        { name = "MAILSENTINEL_SCAN_TIMEOUT_SECONDS", value = tostring(var.scan_timeout_seconds) },
      ]
    }
  ])

  tags = var.tags
}

resource "aws_lb_listener" "https" {
  count = var.acm_certificate_arn == "" ? 0 : 1

  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.acm_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn
  }

  tags = var.tags
}

resource "aws_ecs_service" "api" {
  name            = "${var.name_prefix}-api"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.api.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"

  enable_execute_command = false

  deployment_minimum_healthy_percent = var.environment == "dev" ? 0 : 100
  deployment_maximum_percent         = 200
  # AWS ECS rejects health_check_grace_period_seconds when no load_balancer is attached.
  health_check_grace_period_seconds = var.acm_certificate_arn != "" ? (var.environment == "dev" ? 60 : 120) : null

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.task_subnet_ids
    security_groups  = [var.ecs_security_group_id]
    assign_public_ip = var.assign_public_ip
  }

  # AWS ECS rejects load_balancer when target_group has no associated ALB listener.
  # When acm_certificate_arn is empty, port 80 is redirect-only and https has count = 0.
  dynamic "load_balancer" {
    for_each = var.acm_certificate_arn != "" ? [1] : []
    content {
      target_group_arn = aws_lb_target_group.api.arn
      container_name   = "api"
      container_port   = var.container_port
    }
  }

  propagate_tags = "SERVICE"
  tags           = var.tags

  depends_on = [
    aws_lb_listener.http,
    aws_lb_listener.http_redirect,
    aws_lb_listener.https,
  ]
}

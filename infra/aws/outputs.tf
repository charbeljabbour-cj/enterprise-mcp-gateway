output "vpc_id" {
  description = "ID of the isolated gateway VPC."
  value       = aws_vpc.gateway.id
}

output "ecs_cluster_name" {
  description = "ECS Fargate cluster hosting the MCP gateway."
  value       = aws_ecs_cluster.gateway.name
}

output "api_gateway_endpoint" {
  description = "HTTP API Gateway endpoint protected by JWT authorizer."
  value       = aws_apigatewayv2_api.gateway.api_endpoint
}

output "secrets_manager_arn" {
  description = "ARN of the Secrets Manager secret holding gateway configuration."
  value       = aws_secretsmanager_secret.gateway_config.arn
}

output "cloudwatch_log_group" {
  description = "CloudWatch log group capturing gateway and access logs."
  value       = aws_cloudwatch_log_group.gateway.name
}

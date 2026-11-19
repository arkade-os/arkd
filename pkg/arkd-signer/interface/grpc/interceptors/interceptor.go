package interceptors

import "google.golang.org/grpc"

func UnaryInterceptor() grpc.ServerOption {
	return grpc.ChainUnaryInterceptor(
		unaryPanicRecoveryInterceptor(),
		unaryLogger,
	)
}

func StreamInterceptor() grpc.ServerOption {
	return grpc.ChainStreamInterceptor(
		streamPanicRecoveryInterceptor(),
		streamLogger,
	)
}

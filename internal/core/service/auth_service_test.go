package service_test

import (
	"context"
	"errors"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/service"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"golang.org/x/crypto/bcrypt"
)

// ========================================
// MOCK REPOSITORY
// ========================================

type MockUserRepository struct {
	mock.Mock
}

func (m *MockUserRepository) Create(ctx context.Context, user *domain.User) error {
	args := m.Called(ctx, user)
	// Simulate database behavior: set ID and timestamps
	if args.Error(0) == nil {
		user.ID = uuid.New()
		user.CreatedAt = time.Now()
		user.UpdatedAt = time.Now()
	}
	return args.Error(0)
}

func (m *MockUserRepository) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	args := m.Called(ctx, email)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.User), args.Error(1)
}

func (m *MockUserRepository) FindByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	args := m.Called(ctx, id)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.User), args.Error(1)
}

// ========================================
// TEST: Register Function
// ========================================

func TestAuthService_Register(t *testing.T) {
	jwtSecret := "test-jwt-secret-key-for-testing"

	t.Run("should register user successfully", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		mockRepo.On("Create", mock.Anything, mock.MatchedBy(func(user *domain.User) bool {
			return user.Email == "test@example.com" && user.FullName == "Test User"
		})).Return(nil)

		req := domain.RegisterRequest{
			Email:    "test@example.com",
			Password: "SecurePass123",
			FullName: "Test User",
		}

		// Act
		result, err := authService.Register(context.Background(), req)

		// Assert
		assert.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, "test@example.com", result.Email)
		assert.Equal(t, "Test User", result.FullName)
		assert.NotEqual(t, uuid.Nil, result.ID)
		mockRepo.AssertExpectations(t)
	})

	t.Run("should fail with duplicate email", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		mockRepo.On("Create", mock.Anything, mock.Anything).Return(domain.ErrDuplicateEmail)

		req := domain.RegisterRequest{
			Email:    "existing@example.com",
			Password: "SecurePass123",
			FullName: "Test User",
		}

		// Act
		result, err := authService.Register(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		assert.ErrorIs(t, err, domain.ErrDuplicateEmail)
		mockRepo.AssertExpectations(t)
	})

	t.Run("should fail with invalid email", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		req := domain.RegisterRequest{
			Email:    "invalid-email",
			Password: "SecurePass123",
			FullName: "Test User",
		}

		// Act
		result, err := authService.Register(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		assert.ErrorIs(t, err, domain.ErrValidationFailed)
	})

	t.Run("should fail with short password", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		req := domain.RegisterRequest{
			Email:    "test@example.com",
			Password: "short",
			FullName: "Test User",
		}

		// Act
		result, err := authService.Register(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		assert.ErrorIs(t, err, domain.ErrValidationFailed)
	})

	t.Run("should fail with empty full name", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		req := domain.RegisterRequest{
			Email:    "test@example.com",
			Password: "SecurePass123",
			FullName: "",
		}

		// Act
		result, err := authService.Register(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		assert.ErrorIs(t, err, domain.ErrValidationFailed)
	})

	t.Run("should fail when password exceeds 72 UTF-8 bytes", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		// 20 multi-byte emojis = 20 runes (passes max=72), but 80 bytes (> 72-byte bcrypt limit)
		req := domain.RegisterRequest{
			Email:    "test@example.com",
			Password: strings.Repeat("🔒", 20),
			FullName: "Test User",
		}

		// Act
		result, err := authService.Register(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		assert.ErrorIs(t, err, domain.ErrValidationFailed)
		mockRepo.AssertNotCalled(t, "Create", mock.Anything, mock.Anything)
	})
}

// ========================================
// TEST: Login Function
// ========================================

func TestAuthService_Login(t *testing.T) {
	jwtSecret := "test-jwt-secret-key-for-testing"

	t.Run("should login successfully with valid credentials", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		// Create a user with hashed password
		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte("SecurePass123"), 12)
		existingUser := &domain.User{
			ID:           uuid.New(),
			Email:        "test@example.com",
			PasswordHash: string(hashedPassword),
			FullName:     "Test User",
			CreatedAt:    time.Now(),
			UpdatedAt:    time.Now(),
		}

		mockRepo.On("FindByEmail", mock.Anything, "test@example.com").Return(existingUser, nil)

		req := domain.LoginRequest{
			Email:    "test@example.com",
			Password: "SecurePass123",
		}

		// Act
		result, err := authService.Login(context.Background(), req)

		// Assert
		assert.NoError(t, err)
		assert.NotNil(t, result)
		assert.NotEmpty(t, result.AccessToken)
		assert.Equal(t, "test@example.com", result.User.Email)
		assert.Equal(t, "Test User", result.User.FullName)
		mockRepo.AssertExpectations(t)
	})

	t.Run("should fail with invalid password", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte("CorrectPassword"), 12)
		existingUser := &domain.User{
			ID:           uuid.New(),
			Email:        "test@example.com",
			PasswordHash: string(hashedPassword),
			FullName:     "Test User",
		}

		mockRepo.On("FindByEmail", mock.Anything, "test@example.com").Return(existingUser, nil)

		req := domain.LoginRequest{
			Email:    "test@example.com",
			Password: "WrongPassword",
		}

		// Act
		result, err := authService.Login(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		assert.ErrorIs(t, err, domain.ErrInvalidCredentials)
		mockRepo.AssertExpectations(t)
	})

	t.Run("should fail with non-existent user", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		mockRepo.On("FindByEmail", mock.Anything, "nonexistent@example.com").Return(nil, domain.ErrUserNotFound)

		req := domain.LoginRequest{
			Email:    "nonexistent@example.com",
			Password: "SecurePass123",
		}

		// Act
		result, err := authService.Login(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		assert.ErrorIs(t, err, domain.ErrInvalidCredentials)
		mockRepo.AssertExpectations(t)
	})

	t.Run("should fail with invalid email format", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		req := domain.LoginRequest{
			Email:    "invalid-email",
			Password: "SecurePass123",
		}

		// Act
		result, err := authService.Login(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		assert.ErrorIs(t, err, domain.ErrValidationFailed)
	})
}

// ========================================
// TEST: ValidateToken Function
// ========================================

func TestAuthService_ValidateToken(t *testing.T) {
	jwtSecret := "test-jwt-secret-key-for-testing"

	t.Run("should validate valid token successfully", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		// First, create a valid token by logging in
		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte("SecurePass123"), 12)
		existingUser := &domain.User{
			ID:           uuid.New(),
			Email:        "test@example.com",
			PasswordHash: string(hashedPassword),
			FullName:     "Test User",
			CreatedAt:    time.Now(),
			UpdatedAt:    time.Now(),
		}

		mockRepo.On("FindByEmail", mock.Anything, "test@example.com").Return(existingUser, nil)

		loginReq := domain.LoginRequest{
			Email:    "test@example.com",
			Password: "SecurePass123",
		}

		loginResult, _ := authService.Login(context.Background(), loginReq)
		token := loginResult.AccessToken

		// Act
		userID, err := authService.ValidateToken(token)

		// Assert
		assert.NoError(t, err)
		assert.Equal(t, existingUser.ID, userID)
	})

	t.Run("should fail with invalid token", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		invalidToken := "invalid.token.here"

		// Act
		userID, err := authService.ValidateToken(invalidToken)

		// Assert
		assert.Error(t, err)
		assert.Equal(t, uuid.Nil, userID)
		assert.ErrorIs(t, err, domain.ErrUnauthorized)
	})

	t.Run("should fail with empty token", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		// Act
		userID, err := authService.ValidateToken("")

		// Assert
		assert.Error(t, err)
		assert.Equal(t, uuid.Nil, userID)
		assert.ErrorIs(t, err, domain.ErrUnauthorized)
	})

	t.Run("should fail with token signed with different secret", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		
		// Create service with different secret
		differentSecretService := service.NewAuthService(mockRepo, "different-secret", 15*time.Minute)
		
		// Create token with original secret
		originalService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)
		
		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte("SecurePass123"), 12)
		existingUser := &domain.User{
			ID:           uuid.New(),
			Email:        "test@example.com",
			PasswordHash: string(hashedPassword),
			FullName:     "Test User",
			CreatedAt:    time.Now(),
			UpdatedAt:    time.Now(),
		}

		mockRepo.On("FindByEmail", mock.Anything, "test@example.com").Return(existingUser, nil)

		loginReq := domain.LoginRequest{
			Email:    "test@example.com",
			Password: "SecurePass123",
		}

		loginResult, _ := originalService.Login(context.Background(), loginReq)
		token := loginResult.AccessToken

		// Act - validate with different secret
		userID, err := differentSecretService.ValidateToken(token)

		// Assert
		assert.Error(t, err)
		assert.Equal(t, uuid.Nil, userID)
		assert.ErrorIs(t, err, domain.ErrUnauthorized)
	})

	t.Run("should fail with expired token", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		expiredClaims := jwt.RegisteredClaims{
			Subject:   uuid.New().String(),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(-1 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now().Add(-16 * time.Minute)),
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, expiredClaims).SignedString([]byte(jwtSecret))
		assert.NoError(t, err)

		// Act
		userID, err := authService.ValidateToken(token)

		// Assert
		assert.Error(t, err)
		assert.Equal(t, uuid.Nil, userID)
		assert.ErrorIs(t, err, domain.ErrUnauthorized)
	})

	t.Run("should fail with nil UUID or invalid subject", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		for _, subject := range []string{"", uuid.Nil.String(), "not-a-uuid"} {
			claims := jwt.RegisteredClaims{
				Subject:   subject,
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
				IssuedAt:  jwt.NewNumericDate(time.Now()),
			}
			token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(jwtSecret))
			assert.NoError(t, err)

			// Act
			userID, err := authService.ValidateToken(token)

			// Assert
			assert.Error(t, err)
			assert.Equal(t, uuid.Nil, userID)
			assert.ErrorIs(t, err, domain.ErrUnauthorized)
		}
	})
}

// ========================================
// TEST: Repository Error Handling
// ========================================

func TestAuthService_RepositoryErrors(t *testing.T) {
	jwtSecret := "test-jwt-secret-key-for-testing"

	t.Run("should handle repository error during registration", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		mockRepo.On("Create", mock.Anything, mock.Anything).Return(errors.New("database connection error"))

		req := domain.RegisterRequest{
			Email:    "test@example.com",
			Password: "SecurePass123",
			FullName: "Test User",
		}

		// Act
		result, err := authService.Register(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		mockRepo.AssertExpectations(t)
	})

	t.Run("should handle repository error during login", func(t *testing.T) {
		// Arrange
		mockRepo := new(MockUserRepository)
		authService := service.NewAuthService(mockRepo, jwtSecret, 15*time.Minute)

		mockRepo.On("FindByEmail", mock.Anything, "test@example.com").Return(nil, errors.New("database connection error"))

		req := domain.LoginRequest{
			Email:    "test@example.com",
			Password: "SecurePass123",
		}

		// Act
		result, err := authService.Login(context.Background(), req)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, result)
		mockRepo.AssertExpectations(t)
	})
}

func TestAuthService_JWTExpiryConfig(t *testing.T) {
	jwtSecret := "test-jwt-secret-key-for-testing"

	t.Run("should apply custom expiry duration and fallback when non-positive", func(t *testing.T) {
		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte("SecurePass123"), bcrypt.MinCost)
		existingUser := &domain.User{
			ID:           uuid.New(),
			Email:        "test@example.com",
			PasswordHash: string(hashedPassword),
			FullName:     "Test User",
		}

		cases := []struct {
			name     string
			input    time.Duration
			expected time.Duration
		}{
			{name: "custom 45m", input: 45 * time.Minute, expected: 45 * time.Minute},
			{name: "fallback 15m when zero", input: 0, expected: 15 * time.Minute},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				mockRepo := new(MockUserRepository)
				mockRepo.On("FindByEmail", mock.Anything, "test@example.com").Return(existingUser, nil)
				authService := service.NewAuthService(mockRepo, jwtSecret, tc.input)

				resp, err := authService.Login(context.Background(), domain.LoginRequest{
					Email:    "test@example.com",
					Password: "SecurePass123",
				})
				assert.NoError(t, err)

				parsed, err := jwt.ParseWithClaims(resp.AccessToken, &jwt.RegisteredClaims{}, func(token *jwt.Token) (interface{}, error) {
					return []byte(jwtSecret), nil
				})
				assert.NoError(t, err)
				claims := parsed.Claims.(*jwt.RegisteredClaims)
				assert.Equal(t, tc.expected, claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time))
				mockRepo.AssertExpectations(t)
			})
		}
	})
}

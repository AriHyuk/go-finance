package rest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"go-finance/internal/adapter/handler/rest"
	"go-finance/internal/core/domain"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

type MockCategoryService struct {
	mock.Mock
}

func (m *MockCategoryService) Create(ctx context.Context, userID uuid.UUID, req domain.CreateCategoryRequest) (*domain.CategoryResponse, error) {
	args := m.Called(ctx, userID, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.CategoryResponse), args.Error(1)
}

func (m *MockCategoryService) GetByID(ctx context.Context, userID, categoryID uuid.UUID) (*domain.CategoryResponse, error) {
	args := m.Called(ctx, userID, categoryID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.CategoryResponse), args.Error(1)
}

func (m *MockCategoryService) List(ctx context.Context, userID uuid.UUID, categoryType string) ([]domain.CategoryResponse, error) {
	args := m.Called(ctx, userID, categoryType)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]domain.CategoryResponse), args.Error(1)
}

func (m *MockCategoryService) Update(ctx context.Context, userID, categoryID uuid.UUID, req domain.UpdateCategoryRequest) (*domain.CategoryResponse, error) {
	args := m.Called(ctx, userID, categoryID, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.CategoryResponse), args.Error(1)
}

func (m *MockCategoryService) Delete(ctx context.Context, userID, categoryID uuid.UUID) error {
	args := m.Called(ctx, userID, categoryID)
	return args.Error(0)
}

func setupCategoryTestRouter(handler *rest.CategoryHandler, userID uuid.UUID) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if userID != uuid.Nil {
		r.Use(func(c *gin.Context) {
			c.Set("user_id", userID)
			c.Next()
		})
	}
	g := r.Group("/api/categories")
	{
		g.POST("", handler.Create)
		g.GET("", handler.List)
		g.GET("/:id", handler.GetByID)
		g.PATCH("/:id", handler.Update)
		g.DELETE("/:id", handler.Delete)
	}
	return r
}

func TestCategoryHandler(t *testing.T) {
	userID := uuid.New()
	catID := uuid.New()

	t.Run("creates category - 201 Created", func(t *testing.T) {
		mockSvc := new(MockCategoryService)
		router := setupCategoryTestRouter(rest.NewCategoryHandler(mockSvc, newDiscardLogger()), userID)

		expected := &domain.CategoryResponse{
			ID: catID, Name: "Gaji", Type: "income", CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
		mockSvc.On("Create", mock.Anything, userID, mock.Anything).Return(expected, nil)

		body, _ := json.Marshal(domain.CreateCategoryRequest{Name: "Gaji", Type: "income"})
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/categories", bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusCreated, w.Code)
		assert.Contains(t, w.Body.String(), "Gaji")
	})

	t.Run("lists categories with type query param - 200 OK & 400 invalid type", func(t *testing.T) {
		mockSvc := new(MockCategoryService)
		router := setupCategoryTestRouter(rest.NewCategoryHandler(mockSvc, newDiscardLogger()), userID)

		mockSvc.On("List", mock.Anything, userID, "expense").Return([]domain.CategoryResponse{{ID: catID, Name: "Makan", Type: "expense"}}, nil)
		w1 := httptest.NewRecorder()
		router.ServeHTTP(w1, httptest.NewRequest("GET", "/api/categories?type=expense", nil))
		assert.Equal(t, http.StatusOK, w1.Code)
		assert.Contains(t, w1.Body.String(), "Makan")

		mockSvc.On("List", mock.Anything, userID, "bad").Return(nil, domain.ErrValidationFailed)
		w2 := httptest.NewRecorder()
		router.ServeHTTP(w2, httptest.NewRequest("GET", "/api/categories?type=bad", nil))
		assert.Equal(t, http.StatusBadRequest, w2.Code)
	})

	t.Run("gets, updates, and deletes category", func(t *testing.T) {
		mockSvc := new(MockCategoryService)
		router := setupCategoryTestRouter(rest.NewCategoryHandler(mockSvc, newDiscardLogger()), userID)

		mockSvc.On("GetByID", mock.Anything, userID, catID).Return(&domain.CategoryResponse{ID: catID, Name: "Makan"}, nil)
		w1 := httptest.NewRecorder()
		router.ServeHTTP(w1, httptest.NewRequest("GET", "/api/categories/"+catID.String(), nil))
		assert.Equal(t, http.StatusOK, w1.Code)

		mockSvc.On("Update", mock.Anything, userID, catID, mock.Anything).Return(&domain.CategoryResponse{ID: catID, Name: "Kuliner"}, nil)
		w2 := httptest.NewRecorder()
		req2 := httptest.NewRequest("PATCH", "/api/categories/"+catID.String(), bytes.NewBufferString(`{"name":"Kuliner"}`))
		req2.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w2, req2)
		assert.Equal(t, http.StatusOK, w2.Code)

		mockSvc.On("Delete", mock.Anything, userID, catID).Return(nil)
		w3 := httptest.NewRecorder()
		router.ServeHTTP(w3, httptest.NewRequest("DELETE", "/api/categories/"+catID.String(), nil))
		assert.Equal(t, http.StatusNoContent, w3.Code)
	})
}

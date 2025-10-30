import React, { useEffect, useState, useCallback, useMemo } from 'react';
import {
  SafeAreaView,
  StyleSheet,
  View,
  ActivityIndicator,
  Platform,
  Alert,
} from 'react-native';
import { NavigationContainer } from '@react-navigation/native';
import { createStackNavigator } from '@react-navigation/stack';
import AsyncStorage from '@react-native-async-storage/async-storage';
import messaging from '@react-native-firebase/messaging';
import { enableScreens } from 'react-native-screens';
import { GestureHandlerRootView } from 'react-native-gesture-handler';

import AuthContext from './contexts/AuthContext';
import UserContext from './contexts/UserContext';
import RideContext from './contexts/RideContext';

import LoginScreen from './screens/LoginScreen';
import RegisterScreen from './screens/RegisterScreen';
import ProfileScreen from './screens/ProfileScreen';
import VehicleScreen from './screens/VehicleScreen';
import RideListScreen from './screens/RideListScreen';
import RideDetailScreen from './screens/RideDetailScreen';
import RideCreateScreen from './screens/RideCreateScreen';
import ChatScreen from './screens/ChatScreen';
import RatingScreen from './screens/RatingScreen';
import NotificationsScreen from './screens/NotificationsScreen';
import AdminDashboardScreen from './screens/AdminDashboardScreen';

import api from './services/api';
import { useSocket } from './hooks/useSocket';
import { useNotificationHandler } from './hooks/useNotificationHandler';

enableScreens();

const Stack = createStackNavigator();

function App() {
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [rides, setRides] = useState([]);
  const socket = useSocket(authToken);
  useNotificationHandler();

  // Load token and user info from storage on app start
  useEffect(() => {
    async function bootstrapAsync() {
      try {
        const token = await AsyncStorage.getItem('authToken');
        if (token) {
          setAuthToken(token);
          const userData = await api.getUserProfile(token);
          setUser(userData);
          await messaging().registerDeviceForRemoteMessages();
          const fcmToken = await messaging().getToken();
          if (fcmToken) {
            await api.updateFcmToken(token, fcmToken);
          }
        }
      } catch (e) {
        console.error('Failed to load auth token or user profile', e);
      } finally {
        setLoading(false);
      }
    }
    bootstrapAsync();
  }, []);

  // Refresh user profile on token change
  useEffect(() => {
    if (!authToken) {
      setUser(null);
      return;
    }
    let isMounted = true;
    async function fetchUser() {
      try {
        const userData = await api.getUserProfile(authToken);
        if (isMounted) setUser(userData);
      } catch (e) {
        console.error('Failed to refresh user profile', e);
      }
    }
    fetchUser();
    return () => {
      isMounted = false;
    };
  }, [authToken]);

  // Listen for real-time ride updates via socket
  useEffect(() => {
    if (!socket) return;
    const handleRideUpdate = (updatedRides) => {
      setRides(updatedRides);
    };
    socket.on('rideUpdates', handleRideUpdate);
    return () => {
      socket.off('rideUpdates', handleRideUpdate);
    };
  }, [socket]);

  // Authentication actions
  const signIn = useCallback(async (credentials) => {
    try {
      const { token, user: userData } = await api.login(credentials);
      await AsyncStorage.setItem('authToken', token);
      setAuthToken(token);
      setUser(userData);
    } catch (e) {
      Alert.alert('Login failed', e.message || 'Please try again');
      throw e;
    }
  }, []);

  const signOut = useCallback(async () => {
    try {
      await AsyncStorage.removeItem('authToken');
      setAuthToken(null);
      setUser(null);
      setRides([]);
      socket?.disconnect();
    } catch (e) {
      console.error('Error signing out', e);
    }
  }, [socket]);

  const signUp = useCallback(async (registrationData) => {
    try {
      const { token, user: userData } = await api.register(registrationData);
      await AsyncStorage.setItem('authToken', token);
      setAuthToken(token);
      setUser(userData);
    } catch (e) {
      Alert.alert('Registration failed', e.message || 'Please try again');
      throw e;
    }
  }, []);

  // Memoized context values
  const authContextValue = useMemo(
    () => ({
      authToken,
      user,
      signIn,
      signOut,
      signUp,
    }),
    [authToken, user, signIn, signOut, signUp]
  );

  const rideContextValue = useMemo(
    () => ({
      rides,
      setRides,
    }),
    [rides]
  );

  if (loading) {
    return (
      <SafeAreaView style={styles.loadingContainer}>
        <ActivityIndicator size="large" color="#007AFF" />
      </SafeAreaView>
    );
  }

  return (
    <GestureHandlerRootView style={{ flex: 1 }}>
      <AuthContext.Provider value={authContextValue}>
        <UserContext.Provider value={{ user, setUser }}>
          <RideContext.Provider value={rideContextValue}>
            <NavigationContainer>
              <Stack.Navigator
                screenOptions={{
                  headerShown: true,
                  animationEnabled: true,
                }}
              >
                {!authToken ? (
                  <>
                    <Stack.Screen
                      name="Login"
                      component={LoginScreen}
                      options={{ title: 'Sign In' }}
                    />
                    <Stack.Screen
                      name="Register"
                      component={RegisterScreen}
                      options={{ title: 'Create Account' }}
                    />
                  </>
                ) : (
                  <>
                    <Stack.Screen
                      name="RideList"
                      component={RideListScreen}
                      options={{ title: 'Available Rides' }}
                    />
                    <Stack.Screen
                      name="RideDetail"
                      component={RideDetailScreen}
                      options={{ title: 'Ride Details' }}
                    />
                    <Stack.Screen
                      name="RideCreate"
                      component={RideCreateScreen}
                      options={{ title: 'Create Ride' }}
                    />
                    <Stack.Screen
                      name="Profile"
                      component={ProfileScreen}
                      options={{ title: 'Your Profile' }}
                    />
                    <Stack.Screen
                      name="Vehicle"
                      component={VehicleScreen}
                      options={{ title: 'Your Vehicle' }}
                    />
                    <Stack.Screen
                      name="Chat"
                      component={ChatScreen}
                      options={{ title: 'Chat' }}
                    />
                    <Stack.Screen
                      name="Rating"
                      component={RatingScreen}
                      options={{ title: 'Rate Ride' }}
                    />
                    <Stack.Screen
                      name="Notifications"
                      component={NotificationsScreen}
                      options={{ title: 'Notifications' }}
                    />
                    {user?.isAdmin && (
                      <Stack.Screen
                        name="AdminDashboard"
                        component={AdminDashboardScreen}
                        options={{ title: 'Admin Dashboard' }}
                      />
                    )}
                  </>
                )}
              </Stack.Navigator>
            </NavigationContainer>
          </RideContext.Provider>
        </UserContext.Provider>
      </AuthContext.Provider>
    </GestureHandlerRootView>
  );
}

const styles = StyleSheet.create({
  loadingContainer: {
    flex: 1,
    justifyContent: 'center',
    alignItems: 'center',
  },
});

export default App;
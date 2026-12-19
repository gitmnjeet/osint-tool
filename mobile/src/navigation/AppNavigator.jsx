import React from "react";
import { DarkTheme, NavigationContainer } from "@react-navigation/native";
import { createBottomTabNavigator } from "@react-navigation/bottom-tabs";
import { createNativeStackNavigator } from "@react-navigation/native-stack";
import {
  FolderSearch,
  LayoutDashboard,
  Radar,
  Sparkles,
  User,
} from "lucide-react-native";

import { useAuth } from "../hooks/useAuth";
import { ApkAnalysisScreen } from "../screens/ApkAnalysisScreen";
import { CopilotScreen } from "../screens/CopilotScreen";
import { CorrelationFindingsScreen } from "../screens/CorrelationFindingsScreen";
import { DashboardScreen } from "../screens/DashboardScreen";
import { EvidenceLedgerScreen } from "../screens/EvidenceLedgerScreen";
import { InvestigationDetailScreen } from "../screens/InvestigationDetailScreen";
import { InvestigationGraphScreen } from "../screens/InvestigationGraphScreen";
import { InvestigationsListScreen } from "../screens/InvestigationsListScreen";
import { LoginScreen } from "../screens/LoginScreen";
import { OsintLookupScreen } from "../screens/OsintLookupScreen";
import { ProfileSettingsScreen } from "../screens/ProfileSettingsScreen";
import { ReportPreviewScreen } from "../screens/ReportPreviewScreen";
import { ReportsScreen } from "../screens/ReportsScreen";
import { SplashScreen } from "../screens/SplashScreen";
import { COLORS } from "../theme/colors";

const Stack = createNativeStackNavigator();
const Tab = createBottomTabNavigator();

const TraceSutraNavTheme = {
  ...DarkTheme,
  colors: {
    ...DarkTheme.colors,
    primary: COLORS.primary,
    background: COLORS.bg,
    card: COLORS.card,
    text: COLORS.textPrimary,
    border: COLORS.border,
    notification: COLORS.pink,
  },
};

function MainTabs() {
  return (
    <Tab.Navigator
      screenOptions={{
        headerStyle: { backgroundColor: COLORS.card },
        headerTintColor: COLORS.textPrimary,
        headerTitleStyle: { fontWeight: "700", fontSize: 16 },
        tabBarStyle: {
          backgroundColor: COLORS.card,
          borderTopColor: COLORS.border,
          height: 62,
          paddingBottom: 8,
          paddingTop: 6,
        },
        tabBarActiveTintColor: COLORS.primary,
        tabBarInactiveTintColor: COLORS.textSecondary,
        tabBarLabelStyle: { fontSize: 11, fontWeight: "600" },
      }}
    >
      <Tab.Screen
        name="DashboardTab"
        component={DashboardScreen}
        options={{
          title: "Overview",
          tabBarLabel: "Overview",
          tabBarIcon: ({ color, size }) => (
            <LayoutDashboard size={size - 2} color={color} />
          ),
        }}
      />
      <Tab.Screen
        name="CasesTab"
        component={InvestigationsListScreen}
        options={{
          title: "Investigations",
          tabBarLabel: "Cases",
          tabBarIcon: ({ color, size }) => (
            <FolderSearch size={size - 2} color={color} />
          ),
        }}
      />
      <Tab.Screen
        name="OsintTab"
        component={OsintLookupScreen}
        options={{
          title: "OSINT Lookup",
          tabBarLabel: "OSINT",
          tabBarIcon: ({ color, size }) => <Radar size={size - 2} color={color} />,
        }}
      />
      <Tab.Screen
        name="CopilotTab"
        component={CopilotScreen}
        options={{
          title: "AI Copilot",
          tabBarLabel: "Copilot",
          tabBarIcon: ({ color, size }) => <Sparkles size={size - 2} color={color} />,
        }}
      />
      <Tab.Screen
        name="ProfileTab"
        component={ProfileSettingsScreen}
        options={{
          title: "Profile & Settings",
          tabBarLabel: "Settings",
          tabBarIcon: ({ color, size }) => <User size={size - 2} color={color} />,
        }}
      />
    </Tab.Navigator>
  );
}

export function AppNavigator() {
  const { initializing, isAuthenticated } = useAuth();

  if (initializing) {
    return <SplashScreen />;
  }

  return (
    <NavigationContainer theme={TraceSutraNavTheme}>
      <Stack.Navigator
        screenOptions={{
          headerStyle: { backgroundColor: COLORS.card },
          headerTintColor: COLORS.textPrimary,
          headerTitleStyle: { fontWeight: "700" },
          contentStyle: { backgroundColor: COLORS.bg },
        }}
      >
        {!isAuthenticated ? (
          <Stack.Screen
            name="Login"
            component={LoginScreen}
            options={{ headerShown: false }}
          />
        ) : (
          <>
            <Stack.Screen
              name="MainTabs"
              component={MainTabs}
              options={{ headerShown: false }}
            />
            <Stack.Screen
              name="InvestigationDetail"
              component={InvestigationDetailScreen}
              options={{ title: "Case Details" }}
            />
            <Stack.Screen
              name="EvidenceLedger"
              component={EvidenceLedgerScreen}
              options={{ title: "Evidence Ledger" }}
            />
            <Stack.Screen
              name="OsintLookup"
              component={OsintLookupScreen}
              options={{ title: "OSINT Lookup" }}
            />
            <Stack.Screen
              name="CorrelationFindings"
              component={CorrelationFindingsScreen}
              options={{ title: "Correlation Findings" }}
            />
            <Stack.Screen
              name="InvestigationGraph"
              component={InvestigationGraphScreen}
              options={{ title: "Graph Explorer" }}
            />
            <Stack.Screen
              name="ApkAnalysis"
              component={ApkAnalysisScreen}
              options={{ title: "APK Static Analysis" }}
            />
            <Stack.Screen
              name="Reports"
              component={ReportsScreen}
              options={{ title: "Investigation Reports" }}
            />
            <Stack.Screen
              name="ReportPreview"
              component={ReportPreviewScreen}
              options={{ title: "Report Preview" }}
            />
            <Stack.Screen
              name="CopilotWorkspace"
              component={CopilotScreen}
              options={{ title: "AI Copilot" }}
            />
            <Stack.Screen
              name="ProfileSettings"
              component={ProfileSettingsScreen}
              options={{ title: "Profile & Settings" }}
            />
          </>
        )}
      </Stack.Navigator>
    </NavigationContainer>
  );
}
